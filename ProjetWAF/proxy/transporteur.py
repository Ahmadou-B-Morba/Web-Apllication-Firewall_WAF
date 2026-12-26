import os
import sys
# Permet de lancer « python3 proxy/transporteur.py » depuis n'importe où
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from dotenv import load_dotenv
from flask import Flask, request, jsonify, Response
import requests
import logging
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import time
import ssl
from app import waf_middleware  # Middleware WAF pour l'analyse des requêtes

# Configuration
load_dotenv(os.path.join(ROOT, ".env"))
BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:8000").rstrip("/")  # site à protéger
PROXY_HOST = "0.0.0.0"  # Écoute sur toutes les interfaces
PROXY_PORT = 8443  # Port HTTPS pour le proxy (sera ajusté si SSL est désactivé)
TIMEOUT = 10  # Timeout en secondes pour les requêtes vers le backend
MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # Limite de taille des requêtes (16 Mo)

# Configuration SSL/TLS pour le proxy (optionnelle)
try:
    SSL_CONTEXT = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    SSL_CONTEXT.minimum_version = ssl.TLSVersion.TLSv1_2
    SSL_CONTEXT.load_cert_chain(
        certfile=os.path.join(ROOT, "ssl", "cert.pem"),
        keyfile=os.path.join(ROOT, "ssl", "key.pem")
    )
    print("✅ SSL activé avec certificats.")
except FileNotFoundError:
    SSL_CONTEXT = None
    PROXY_PORT = 8080  # Passe en HTTP si SSL est désactivé
    print("⚠️  Fichiers SSL non trouvés. HTTPS désactivé (port 8080 utilisé).")
except Exception as e:
    SSL_CONTEXT = None
    PROXY_PORT = 8080
    print(f"⚠️  Erreur SSL: {e}. HTTPS désactivé (port 8080 utilisé).")

# Initialisation de l'application Flask
app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = MAX_CONTENT_LENGTH

# Configuration du logging (handlers propres au proxy)
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)
for handler in (logging.StreamHandler(), logging.FileHandler(os.path.join(ROOT, "proxy.log"))):
    handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
    logger.addHandler(handler)

# Rate Limiting (100 requêtes/minute par IP)
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["100 per minute"],
    storage_uri="memory://"  # Stockage en mémoire (pour un seul processus)
)

# Appliquer le middleware WAF à toutes les requêtes
app.before_request(waf_middleware)

# Liste des headers à exclure (éviter les conflits avec le backend)
EXCLUDED_HEADERS = [
    'Host',  # Éviter les conflits avec le backend
    'Content-Length',  # Recalculé automatiquement par requests
    'Transfer-Encoding',
    'Connection',
    'X-Forwarded-For',  # Géré manuellement
    'X-Forwarded-Proto'  # Géré manuellement
]

# Headers à ajouter pour le forwarding (transparence)
FORWARDED_HEADERS = {
    'X-Forwarded-For': lambda: request.remote_addr,
    'X-Forwarded-Proto': lambda: request.scheme,
    'X-Forwarded-Host': lambda: request.host
}

def filter_headers(headers, request_obj=None):
    """
    Filtre les headers pour éviter les conflits avec le backend.
    Accepte un objet `request` optionnel pour les tests.
    """
    from flask import request as flask_request

    # Utiliser request_obj si fourni (pour les tests), sinon flask.request
    req = request_obj if request_obj is not None else flask_request

    filtered = {
        key: value for key, value in headers.items()
        if key.lower() not in {h.lower() for h in EXCLUDED_HEADERS}
    }

    # Ajouter les headers forwardés (seulement si req est disponible)
    if req is not None:
        for header, value_func in FORWARDED_HEADERS.items():
            try:
                filtered[header] = value_func()
            except RuntimeError:
                # Si on est hors contexte, ignorer les headers forwardés
                pass
    return filtered

def forward_request(path):
    """
    Transmet la requête au backend via HTTPS et retourne la réponse.
    Gère les erreurs de connexion, timeout, et taille de payload.
    """

    try:
        start_time = time.time()

        # Préparer l'URL du backend (avec path préservé)
        backend_url = f"{BACKEND_URL}/{path.lstrip('/')}"
        if request.query_string:  # les paramètres GET étaient perdus
            backend_url += "?" + request.query_string.decode("latin-1")

        # Préparer les arguments pour requests.request
        req_args = {
            "method": request.method,
            "url": backend_url,
            "headers": filter_headers(request.headers),
            "allow_redirects": False,  # Gérer les redirections manuellement si nécessaire
            "timeout": TIMEOUT,
            "verify": True  # Vérifier le certificat SSL du backend
        }

        # Ajouter le body si la méthode le permet
        if request.method in ['POST', 'PUT', 'PATCH', 'DELETE']:
            req_args["data"] = request.get_data()

        # Envoyer la requête au backend
        resp = requests.request(**req_args)

        # Log des performances
        duration = time.time() - start_time
        logger.info(
            f"Proxy: {request.method} {path} -> {resp.status_code} in {duration:.2f}s"
        )

        # Construire la réponse à retourner au client
        # requests a déjà décompressé le corps : ces headers ne sont plus valables
        a_retirer = {"transfer-encoding", "connection", "content-encoding", "content-length"}
        source = getattr(getattr(resp, "raw", None), "headers", None) or resp.headers
        response_headers = [  # liste : conserve plusieurs Set-Cookie
            (k, v) for k, v in source.items() if k.lower() not in a_retirer
        ]

        return Response(
            response=resp.content,
            status=resp.status_code,
            headers=response_headers
        )

    except requests.exceptions.Timeout:
        logger.error(f"Timeout when forwarding request to {BACKEND_URL}/{path}")
        return jsonify({
            "error": "Backend request timeout",
            "details": f"Request to {BACKEND_URL} timed out after {TIMEOUT}s"
        }), 504

    except requests.exceptions.SSLError as e:
        logger.error(f"SSL error when connecting to {BACKEND_URL}: {e}")
        return jsonify({
            "error": "Backend SSL certificate verification failed"
        }), 502

    except requests.exceptions.ConnectionError as e:
        logger.error(f"Connection error when forwarding request to {BACKEND_URL}/{path}: {e}")
        return jsonify({
            "error": "Backend unavailable",
            "details": f"Could not connect to {BACKEND_URL}"
        }), 502

    except requests.exceptions.RequestException as e:
        logger.error(f"Error forwarding request to {BACKEND_URL}/{path}: {e}")
        return jsonify({
            "error": "Proxy error"
        }), 500

@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'])
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'])
@limiter.limit("100 per minute")  # Rate limiting global
def proxy(path):
    """
    Proxy HTTPS/HTTP qui transmet les requêtes au backend après analyse par le WAF.
    Si la requête est bloquée par le WAF, elle ne parvient pas ici.
    """
    return forward_request(path)

# Gestion des erreurs
@app.errorhandler(404)
def not_found(error):
    """Erreur 404 : Ressource non trouvée."""
    return jsonify({
        "error": "Not found",
        "message": f"Resource {request.path} not found on backend"
    }), 404

@app.errorhandler(429)
def ratelimit_handler(error):
    """Erreur 429 : Trop de requêtes (rate limiting)."""
    retry_after = getattr(error, 'description', '60')  # Valeur par défaut si error est None
    return jsonify({
        "error": "Too many requests",
        "message": "Rate limit exceeded. Try again later.",
        "retry_after": retry_after
    }), 429

@app.errorhandler(413)
def content_too_large(error):
    """Erreur 413 : Payload trop volumineux."""
    return jsonify({
        "error": "Payload too large",
        "message": f"Request size exceeds {MAX_CONTENT_LENGTH // (1024 * 1024)}MB limit"
    }), 413

@app.errorhandler(500)
def internal_error(error):
    """Erreur 500 : Erreur interne du serveur."""
    logger.error(f"Internal server error: {error}")
    return jsonify({
        "error": "Internal server error",
        "message": "An unexpected error occurred"
    }), 500

if __name__ == '__main__':
    if SSL_CONTEXT:
        logger.info(f"Starting WAF Proxy on {PROXY_HOST}:{PROXY_PORT} (HTTPS)...")
    else:
        logger.info(f"Starting WAF Proxy on {PROXY_HOST}:{PROXY_PORT} (HTTP)...")
    app.run(
        host=PROXY_HOST,
        port=PROXY_PORT,
        ssl_context=SSL_CONTEXT,  # None si HTTP, SSLContext si HTTPS
        debug=False,  # Désactiver le mode debug en production
        threaded=True  # Gérer les requêtes en threads (pour les performances)
    )