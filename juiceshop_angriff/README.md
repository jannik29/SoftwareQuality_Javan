# CSRF-Angriff auf den OWASP Juice Shop

Minimaldemo zur Ausarbeitung. Nur lokal und zu Lernzwecken verwenden.
Der OWASP Juice Shop ist eine absichtlich verwundbare Uebungsanwendung.

## Juice Shop starten

```
docker run --rm -p 3000:3000 bkimminich/juice-shop
```

## Variante A: im Browser (HTML + JavaScript)

1. Im Juice Shop (http://localhost:3000) ein Konto anlegen und anmelden.
2. `angreifer.html` im selben Browser oeffnen (Doppelklick genuegt).
3. Das Skript schickt im Hintergrund einen POST an `/profile`. Der Browser
   haengt das Session-Cookie automatisch an. Danach steht im Profil der
   Benutzername `CSRF_Pwned`, ohne dass das Opfer etwas angeklickt hat.

Hinweis: Aktuelle Browser schicken das Cookie bei fremden Formularen oft
nicht mehr mit (SameSite-Standard). Fuer die Browser-Variante daher ggf.
einen aelteren Browser verwenden. Die Server-Luecke besteht trotzdem, das
zeigt Variante B.

## Variante B: als Nachweis ohne Browser (Python)

```
python3 csrf_nachweis.py
```

Legt ein Opferkonto an, meldet es an und sendet die gefaelschte Anfrage
ohne CSRF-Token und mit fremder Herkunft. Gibt den Benutzernamen vorher
und nachher aus.

## Dateien

- `angreifer.html` – die praeparierte Angreiferseite (HTML + minimales JS)
- `csrf_nachweis.py` – reproduzierbarer Nachweis ohne Browser
