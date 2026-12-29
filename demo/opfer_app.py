"""Absichtlich verwundbare Mini-Anwendung zur Demonstration von CSRF.

Start:  python3 opfer_app.py <modus> [port]
Modi:   ohne | lax | strict | token | fetch | kombi
Nur lokal (Loopback) und nur zu Lernzwecken verwenden.
"""
import hashlib
import hmac
import html
import secrets
import sys
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MODUS = sys.argv[1] if len(sys.argv) > 1 else "ohne"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8000
COOKIE_ATTRIBUTE = {
    "ohne": "",  # Browser-Standard entscheidet
    "lax": "; SameSite=Lax",
    "strict": "; SameSite=Strict",
    # None: Cookie wird immer gesendet, damit nur Token/Header schuetzen
    "token": "; SameSite=None; Secure",
    "fetch": "; SameSite=None; Secure",
    "kombi": "; SameSite=Lax; Secure",
}
SCHLUESSEL = secrets.token_bytes(32)
SITZUNGEN = {}  # Sitzungs-ID -> E-Mail-Adresse
SICHERE_METHODEN = {"GET", "HEAD", "OPTIONS"}


def signiere(sitzung, zufall):
    nachricht = f"{len(sitzung)}!{sitzung}!{len(zufall)}!{zufall}"
    return hmac.new(SCHLUESSEL, nachricht.encode(), hashlib.sha256).hexdigest()


def erzeuge_token(sitzung):
    zufall = secrets.token_hex(16)
    return f"{signiere(sitzung, zufall)}.{zufall}"


def token_gueltig(sitzung, token):
    mac, _, zufall = token.partition(".")
    erwartet = signiere(sitzung, zufall)
    return hmac.compare_digest(mac.encode(), erwartet.encode())


def herkunft_erlaubt(methode, header):
    if methode in SICHERE_METHODEN:
        return True
    site = header.get("Sec-Fetch-Site")
    if site is not None:
        return site in ("same-origin", "none")
    # Rueckfallebene fuer alte Browser: Origin muss zum Host passen
    herkunft = header.get("Origin")
    return herkunft is not None and urlsplit(herkunft).netloc == header.get("Host")


class App(BaseHTTPRequestHandler):
    def sitzung(self):
        c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        return c["sid"].value if "sid" in c and c["sid"].value in SITZUNGEN else None

    def antworte(self, status, text, **header):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for name, wert in header.items():
            self.send_header(name.replace("_", "-"), wert)
        self.end_headers()
        self.wfile.write(f"<!doctype html><title>Opfer-App</title>{text}".encode())

    def aendere_email(self, methode, daten):
        sitzung = self.sitzung()
        if sitzung is None:
            return self.antworte(401, "Nicht angemeldet")
        if MODUS == "kombi" and methode != "POST":
            return self.antworte(405, "Nur POST erlaubt")
        if MODUS in ("fetch", "kombi") and not herkunft_erlaubt(methode, self.headers):
            return self.antworte(403, "Fremde Herkunft")
        if MODUS in ("token", "kombi") and methode not in SICHERE_METHODEN:
            if not token_gueltig(sitzung, daten.get("csrf", [""])[0]):
                return self.antworte(403, "CSRF-Token ungueltig")
        SITZUNGEN[sitzung] = daten.get("email", [""])[0]
        self.antworte(200, "E-Mail-Adresse geaendert")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/login":  # vereinfachte Anmeldung ohne Passwort
            sitzung = secrets.token_urlsafe(32)
            SITZUNGEN[sitzung] = "opfer@example.org"
            attribute = "; Path=/; HttpOnly" + COOKIE_ATTRIBUTE[MODUS]
            return self.antworte(200, "Angemeldet", Set_Cookie=f"sid={sitzung}{attribute}")
        if url.path == "/email":  # Fehler: GET veraendert den Zustand
            return self.aendere_email("GET", parse_qs(url.query))
        sitzung = self.sitzung()
        if sitzung is None:
            return self.antworte(401, "Nicht angemeldet")
        self.antworte(200, f"""<p id="email">{html.escape(SITZUNGEN[sitzung])}</p>
<form action="/email" method="POST">
  <input name="email" value="neu@example.org">
  <input type="hidden" name="csrf" value="{erzeuge_token(sitzung)}">
  <button>Speichern</button>
</form>""")

    def do_POST(self):
        laenge = int(self.headers.get("Content-Length", 0))
        daten = parse_qs(self.rfile.read(laenge).decode())
        if urlsplit(self.path).path != "/email":
            return self.antworte(404, "Nicht gefunden")
        self.aendere_email("POST", daten)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print(f"Opfer-App im Modus '{MODUS}': http://localhost:{PORT}/login")
    ThreadingHTTPServer(("127.0.0.1", PORT), App).serve_forever()
