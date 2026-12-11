# CVSS-vagt

En driftsklar overvågningsagent, som hver time finder nye eller ændrede sårbarheder med **CVSS 7,0+** for:

- Microsoft
- Citrix
- Fortinet
- Zyxel

Agenten sender en samlet besked via **e-mail** og **Microsoft Teams** og publicerer et søgbart **webdashboard**.

## Arkitektur

- **Datakilde:** NIST NVD CVE API 2.0, filtreret på producentens CPE, officielle referencedomæner og producentnavn.
- **Kørsel:** GitHub Actions kl. 17 minutter over hver time.
- **State:** `dashboard/data/vulnerabilities.json` gemmes i repositoryet, så samme hændelse ikke sendes igen.
- **Dashboard:** Statisk GitHub Pages-side uden tredjeparts-JavaScript.
- **Teams:** En webhook oprettet med Teams-appen **Workflows**.
- **E-mail:** SMTP med STARTTLS eller SSL.

Agenten overvåger NVD's `lastModified`-vindue, ikke kun publiceringsdatoen. Derfor registreres både nye CVE'er og ændringer i CVSS-score, severity eller vector. Der anvendes to timers overlap mellem kørsler, og CVE-id'er deduplikeres.

> **Vigtigt:** NVD kan publicere eller berige en CVE senere end producenten. Dashboardet linker så vidt muligt direkte til producentens advisory; kontrollér altid producentens advisory før patching eller mitigering.

## Hurtig installation

### 1. Opret repository

1. Opret et nyt GitHub-repository, fx `cvss-vagt`.
2. Kopiér hele dette projekt ind i repositoryet.
3. Brug `main` som default branch, eller tilpas branchopsætningen efter behov.

### 2. Tillad workflowet at gemme state

Gå til **Settings → Actions → General → Workflow permissions** og vælg **Read and write permissions**.

Hvis `main` er beskyttet, skal branch protection tillade, at GitHub Actions kan pushe ændringen til `dashboard/data/vulnerabilities.json`. Uden dette kan agenten ikke bevare deduplikations-state mellem kørsler.

### 3. Aktivér GitHub Pages

Gå til **Settings → Pages** og vælg **GitHub Actions** som Source.

Efter første kørsel vises dashboardets adresse i workflowets deployment-resultat.

### 4. Opret Teams-webhook

De gamle Office 365 connector-webhooks er udfaset. Brug derfor Teams **Workflows**:

1. Åbn den ønskede kanal eller chat i Microsoft Teams.
2. Vælg **… → Workflows**.
3. Vælg en skabelon som **Send webhook alerts to a channel**, eller opret et workflow med triggeren **When a Teams webhook request is received**.
4. Gem workflowet og kopiér webhook-URL'en.
5. Opret repository-secret'en `TEAMS_WEBHOOK_URL` med URL'en.
6. Tilføj mindst én medejer til workflowet, så det ikke bliver forældreløst, hvis ejeren forlader organisationen.

### 5. Konfigurér e-mail

Opret disse **Actions secrets** under **Settings → Secrets and variables → Actions**:

| Secret | Påkrævet | Eksempel/beskrivelse |
|---|---:|---|
| `SMTP_HOST` | Ja | SMTP-serverens værtsnavn |
| `SMTP_PORT` | Nej | Standard: `587` |
| `SMTP_USER` | Kun ved login | Servicekontoens brugernavn |
| `SMTP_PASSWORD` | Kun ved login | Servicekontoens adgangskode/app-password |
| `SMTP_FROM` | Ja | Afsenderadresse |
| `SMTP_TO` | Ja | Én eller flere adresser, kommasepareret |
| `NVD_API_KEY` | Nej | Anbefalet for bedre NVD-rate limits |

Opret efter behov disse **Actions variables**:

| Variable | Standard | Beskrivelse |
|---|---|---|
| `DASHBOARD_URL` | Tom | Den publicerede GitHub Pages-URL, som indsættes i beskederne |
| `SMTP_STARTTLS` | `true` | Brug STARTTLS |
| `SMTP_SSL` | `false` | Brug implicit SSL i stedet for STARTTLS |

Hvis Exchange Online anvendes med `smtp.office365.com`, skal den valgte servicekonto og tenant-konfiguration tillade den relevante SMTP-godkendelsesmetode. Brug ikke en personlig adgangskode i repositoryet.

### 6. Start agenten

1. Gå til **Actions → CVSS-vagt → Run workflow**.
2. Første kørsel opretter en baseline og sender som standard **ikke** historiske alarmer.
3. Efterfølgende nye eller ændrede fund udløser e-mail og Teams-besked.
4. Workflowet fortsætter automatisk hver time.

GitHub kan forsinke planlagte workflows ved høj belastning. Derfor kører agenten kl. `:17` i stedet for præcis på hel time.

## Dashboard

Dashboardet indeholder:

- samlet antal fund;
- Critical/High-optælling;
- fund publiceret de seneste 30 dage;
- søgning i CVE, producent, vector og beskrivelse;
- filtrering på producent og severity;
- sortering efter ændringsdato, publiceringsdato eller CVSS-score.

## Konfiguration

Workflowet sætter følgende miljøvariable:

| Variabel | Standard | Betydning |
|---|---|---|
| `MIN_CVSS` | `7.0` | Laveste score, der gemmes og varsles |
| `VENDORS` | `microsoft,citrix,fortinet,zyxel` | Producenter der overvåges |
| `REQUIRED_CHANNELS` | `email,teams` | Kanaler som skal leveres |
| `INITIAL_LOOKBACK_HOURS` | `48` | Første hentningsvindue |
| `FETCH_OVERLAP_HOURS` | `2` | Overlap mod mistede ændringer |
| `MAX_HISTORY` | `2000` | Maksimalt antal CVE'er i dashboardet |
| `INITIAL_NOTIFY` | `false` | Sæt til `true` for at varsle baseline-fund |

Hvis en beskedkanal fejler eller mangler konfiguration, bliver hændelsen stående i `pending_notifications` og forsøges igen ved næste kørsel. Dashboard og state bliver stadig opdateret.

## Lokal test

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q
PYTHONPATH=src python -m cvss_vagt \
  --fixture tests/fixtures/nvd_sample.json \
  --data-file /tmp/cvss-vagt-test.json \
  --no-notify
```

For at se dashboardet lokalt:

```bash
python -m http.server 8000 --directory dashboard
```

Åbn derefter `http://localhost:8000`.

## Sikkerhed og drift

- Alle credentials ligger som GitHub Actions secrets, ikke i kode eller dashboard.
- Dashboardet er som udgangspunkt offentligt på GitHub Pages. Brug et privat/intern hostingmål, hvis CVE-noter senere udvides med interne data.
- Teams-kort begrænses til 12 fund pr. besked for at holde sig under webhookens payloadgrænse; resten fremgår af dashboardet.
- Koden bruger retry/backoff ved midlertidige NVD-fejl og deduplikerer på CVE-id samt CVSS-fingerprint.
- En NVD API-nøgle anbefales, men er ikke et krav ved normal timekørsel.

## Officiel dokumentation

- NVD CVE API: https://nvd.nist.gov/developers/vulnerabilities
- GitHub Actions schedules: https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule
- GitHub Pages custom workflows: https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages
- Teams Workflows webhooks: https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook
