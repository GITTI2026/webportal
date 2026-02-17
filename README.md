# MSBG Letztverbraucher-Webportal

Dieses Portal demonstriert ein Endkunden-Frontend für Messdaten gemäß den Anforderungen eines transparenten Letztverbraucherportals:

- Login mit **2-Faktor-Authentifizierung (TOTP)**.
- Import von Zeitreihendaten über eine **ORDS-Schnittstelle** (JSON).
- Manuelle Pflege von **Verbrauchspreis** und **Einspeisevergütung** (€/kWh).
- Berechnung von **Verbrauchskosten** und **Einspeiseumsatz** auf Basis importierter Zeitreihen.

## Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Danach unter `http://localhost:5000` öffnen.

## Erwartetes ORDS-JSON

Das Portal akzeptiert direkt eine Liste oder eine Liste unter `items`, `data` oder `results`.
Je Eintrag werden folgende Felder ausgewertet:

- Zeitstempel: `timestamp` oder `ts` oder `datetime`
- Verbrauch: `consumption_kwh` oder `verbrauch_kwh` oder `consumption`
- Einspeisung: `feedin_kwh` oder `einspeisung_kwh` oder `feedin`

Beispiel:

```json
{
  "items": [
    {"timestamp": "2026-01-01T00:00:00Z", "consumption_kwh": 0.42, "feedin_kwh": 0.05}
  ]
}
```
