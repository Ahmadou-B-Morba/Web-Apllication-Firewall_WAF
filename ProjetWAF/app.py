from flask import Flask, request, jsonify
from logs.logger import log_attack
from regles.loader import RuleLoader
from moteur_ia.analyseur import AnalyseurWAF
import redis
from redis import Redis
import hashlib
import json
import re

app = Flask(__name__)

# --- Configuration Redis (optionnelle) ---
REDIS_AVAILABLE = False
redis_client = None

try:
    redis_client = Redis(host='localhost', port=6379, db=0)
    redis_client.ping()  # Teste la connexion
    REDIS_AVAILABLE = True
    print("✅ Redis connecté avec succès")
except Exception as e:
    REDIS_AVAILABLE = False
    print(f"⚠️  Redis non disponible: {e}. Le cache sera désactivé.")

# --- Fonction pour générer une clé de cache unique ---
def generate_cache_key():
    """Génère une clé unique pour le cache Redis.

    Inclut le corps de la requête (form/JSON/raw) en plus de path+query+method :
    sans ça, deux requêtes POST différentes vers la même URL (ex: un payload
    malveillant puis une requête légitime) partageraient la même entrée de
    cache, faisant bloquer à tort tout trafic légitime pendant le TTL.
    """
    raw = json.dumps([
        request.method,
        request.path,
        request.query_string.decode("latin-1"),
        request.get_data(cache=True).decode("latin-1"),
        request.content_type or "",
        headers_a_analyser(),  # sinon un header malveillant échappe au scan
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()

def headers_a_analyser():
    return [
        (k, v) for k, v in request.headers.items()
        if k.lower() not in HEADERS_EXCLUS_DU_SCAN
    ]

def extraire_textes(data):
    """Retourne toutes les chaînes d'un JSON (clés et valeurs), à toute profondeur."""
    pile = [data]
    while pile:
        element = pile.pop()
        if isinstance(element, str):
            yield element
        elif isinstance(element, dict):
            pile.extend(element.keys())
            pile.extend(element.values())
        elif isinstance(element, list):
            pile.extend(element)

def valeurs_a_analyser():
    """Tout ce que le WAF doit inspecter dans la requête."""
    yield request.path
    for source in (request.args, request.form):
        for key, values in source.lists():  # lists() : garde les paramètres répétés
            yield key
            yield from values

    body = request.get_json(silent=True)
    if body is not None:
        yield from extraire_textes(body)
    elif request.mimetype not in ("multipart/form-data", "application/x-www-form-urlencoded"):
        # Texte brut, XML, JSON mal formé... : on analyse le corps tel quel
        yield request.get_data(cache=True).decode("utf-8", errors="ignore")

    for _, value in headers_a_analyser():
        yield value

# --- Initialisation du moteur de règles ---
waf_loader = RuleLoader()
waf_loader.load_all()

# --- Routes à exclure (ex: static files) ---
EXCLUDED_ROUTES = ["/static/", "/favicon.ico"]

# Headers HTTP standards à exclure du scan de signatures.
# Ce sont des headers protocolaires, imposés par le navigateur/curl/le client
# HTTP, jamais vraiment "attaquables" en pratique, mais dont la syntaxe
# standard déclenche de faux positifs :
#   - Accept: "*/*" contient la sous-chaîne "/*", qui matche le pattern de
#     commentaire SQL détecté par INJ-001. Résultat : la quasi-totalité des
#     clients HTTP (curl, navigateurs) se faisaient bloquer par leur PROPRE
#     header Accept par défaut, indépendamment de tout payload.
#   - Content-Type multipart contient des ";" (boundary=...), Accept-Language
#     contient des virgules/points-virgules, etc.
# On garde volontairement le scan sur User-Agent, Referer, Cookie, Origin,
# X-Forwarded-For et tout header non standard : ce sont de vrais vecteurs
# d'attaque (payloads XSS/SQLi injectés dans un header, usurpation d'IP...).
HEADERS_EXCLUS_DU_SCAN = {
    "host",
    "accept",
    "accept-encoding",
    "accept-language",
    "accept-charset",
    "connection",
    "content-length",
    "content-type",
    "cache-control",
    "pragma",
    "upgrade-insecure-requests",
    "dnt",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
}

# TTL du cache Redis, en secondes.
# - Un verdict "bloqué" reste en cache plus longtemps : peu de raisons pour
#   qu'une même requête malveillante devienne légitime dans l'intervalle.
# - Un verdict "autorisé" a un TTL plus court : si les règles WAF sont mises
#   à jour (ajout d'une signature), on ne veut pas laisser passer trop
#   longtemps une requête qui vient d'être requalifiée de dangereuse.
CACHE_TTL_BLOCKED = 300   # 5 minutes
CACHE_TTL_ALLOWED = 60    # 1 minute

SCORES = {"low": 0.3, "medium": 0.6, "high": 0.8, "critical": 1.0}

def journaliser(attaque):
    """Journalise une requête bloquée (y compris rejouée depuis le cache)."""
    log_attack(
        ip=request.remote_addr,
        method=request.method,
        uri=request.path,
        user_agent=request.headers.get('User-Agent', 'Unknown'),
        **attaque,
    )

# --- Middleware WAF ---
@app.before_request
def waf_middleware():
    # Exclure les routes sûres
    # (uniquement en lecture et sans paramètres, pour ne pas servir de contournement)
    if (request.method in ("GET", "HEAD") and not request.query_string
            and any(request.path.startswith(route) for route in EXCLUDED_ROUTES)):
        return None

    # Générer la clé de cache
    cache_key = generate_cache_key()

    # Vérifier si la requête est déjà en cache (bloquée OU autorisée)
    if REDIS_AVAILABLE:
        cached_raw = redis_client.get(cache_key)
        if cached_raw:
            try:
                cached = json.loads(cached_raw)
            except (TypeError, ValueError):
                # Ancien format de cache (texte brut = toujours bloqué) :
                # on l'interprète comme tel plutôt que de planter.
                return cached_raw.decode("utf-8"), 400

            if cached.get("status") == "blocked":
                if cached.get("attack"):
                    journaliser(cached["attack"])
                return cached["response"], 400
            # status == "allowed" : on ne rejoue pas le scan de règles,
            # on laisse Flask traiter la requête normalement.
            return None

    try:
        for value in valeurs_a_analyser():
            if value:
                value = str(value)
                decode = AnalyseurWAF._nettoyer_donnees(value)
                match = waf_loader.check(value) or (
                    decode != value and waf_loader.check(decode)
                )
                if match:
                    regle_id = match.get("id", "")
                    attaque = {
                        "attack_type": f"[{regle_id}] {match.get('nom')}",
                        # Ne jamais écrire en clair une donnée sensible (DLP)
                        "payload": "[MASQUE]" if regle_id.startswith("DLP") else value,
                        "risk_score": SCORES.get(match.get("gravite")),
                        "is_obfuscated": decode != value,
                    }
                    journaliser(attaque)
                    response = "<h1>🚫 Accès Refusé</h1><p>Requête bloquée pour des raisons de sécurité.</p>"
                    if REDIS_AVAILABLE:
                        redis_client.setex(
                            cache_key,
                            CACHE_TTL_BLOCKED,
                            json.dumps({"status": "blocked", "response": response, "attack": attaque}),
                        )
                    return response, 400
    except Exception as e:
        app.logger.error(f"WAF Error: {e}")
        return None

    # Aucune règle déclenchée : mémoriser le verdict "autorisé" pour éviter
    # de rescanner une requête identique tant que le cache est valide.
    if REDIS_AVAILABLE:
        redis_client.setex(
            cache_key,
            CACHE_TTL_ALLOWED,
            json.dumps({"status": "allowed"}),
        )

    return None

# --- Routes ---
@app.route('/')
def home():
    return "<h1>Bienvenue</h1><p>Le serveur est sous protection WAF.</p>"

@app.route('/clear_cache')
def clear_cache():
    """Vide le cache Redis (réservé à la machine locale)."""
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return "Accès interdit.", 403
    if REDIS_AVAILABLE:
        redis_client.flushdb()
        return "Cache Redis vidé avec succès.", 200
    else:
        return "Redis non disponible. Rien à vider.", 200

if __name__ == '__main__':
    app.run(debug=True, port=5000)