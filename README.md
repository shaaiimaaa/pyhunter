# 🐍 PyHunter

> Chasse aux menaces hors SIEM : on lui donne une capture réseau et des journaux
> d'authentification, il reconstitue l'attaque et rend un rapport prêt à lire.

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Tests](https://img.shields.io/badge/tests-75%20passed-brightgreen)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)
![Données](https://img.shields.io/badge/données-100%25%20synthétiques-lightgrey)

---

## Ce que PyHunter trouve en 1 commande

Sur le scénario de laboratoire fourni (`samples/`), une seule analyse remonte
toute la chaîne d'attaque, de la reconnaissance au mouvement latéral :

| # | Ce qui s'est passé | Indice | Sévérité |
|---|---|---|---|
| ALR-001 | L'attaquant `192.168.56.10` scanne les ports de `srv-web` | PCAP, SYN | 🟡 moyenne |
| ALR-002 | Brute force SSH, **suivi d'une connexion réussie** (`webadmin`) | auth.log | 🔴 critique, compromission |
| ALR-003 | `srv-web` exfiltre des données par tunnel DNS vers `exfil-lab.test` | PCAP, DNS TXT | 🟠 haute |
| ALR-004 | `srv-web` tente un brute force RDP vers un poste RH | EVTX 4625 | 🟠 haute |

Au total, 1 508 événements normalisés, 4 alertes, 1 compromission et 3 IOC.
Le rapport complet est dans [`exemple_rapport/`](exemple_rapport/).

L'intérêt est le **pivot** : `srv-web` passe de victime (ALR-002) à source de
l'attaque (ALR-003, ALR-004). Le déroulé minute par minute est détaillé dans
[`samples/SCENARIO.md`](samples/SCENARIO.md).

---

## Démarrage rapide

```bash
git clone https://github.com/shaaiimaaa/pyhunter.git
cd pyhunter
python -m venv .venv && source .venv/bin/activate   # Windows : .venv\Scripts\activate
pip install -r requirements.txt && pip install -e .

pyhunter analyze \
  --pcap samples/lab.pcap \
  --authlog samples/auth.log \
  --evtx samples/security.xml \
  --year 2026 --offline -o rapport/
```

Ouvrez ensuite `rapport/rapport.html` dans un navigateur. `rapport/rapport.json`
contient les mêmes données pour un traitement automatique.

Pour régénérer le jeu de données (même graine, mêmes fichiers) :

```bash
python scripts/generate_lab_data.py --out samples --seed 42
```

---

## Comment ça marche

1. **Lire.** Trois analyseurs ramènent tout au même format `Event` (horodatage UTC) :
   `pcap.py` (SYN, SYN-ACK, DNS via scapy), `authlog.py` (syslog classique et
   RFC 3339) et `evtx.py` (événements 4624/4625, `.evtx` ou export XML `wevtutil`).
2. **Détecter.** Chaque règle YAML ouvre une fenêtre glissante par groupe
   (par IP source en général). Les compteurs sont incrémentaux, et un épisode
   d'attaque donne **une** alerte, pas une par paquet.
3. **Relier.** La corrélation fait remonter ce qu'une règle seule ne voit pas :
   - une connexion réussie dans les 30 min après un brute force fait passer l'alerte en critique (+ T1078) ;
   - les ports qui ont répondu SYN-ACK pendant un scan sont listés comme ouverts ;
   - les alertes d'une même source sont regroupées en campagne, dans l'ordre de la Kill Chain.
4. **Enrichir.** Les IOC publics sont vérifiés sur VirusTotal v3, avec un cache
   SQLite de 7 jours. À partir de 3 moteurs « malveillant », la sévérité monte d'un cran.
5. **Rapporter.** HTML autonome et imprimable, et JSON : correspondance ATT&CK,
   étapes Kill Chain, preuves, et empreinte SHA-256 de chaque fichier analysé.

---

## Écrire une règle

Les règles vivent dans `rules/`, hors du code. Exemple réel :

```yaml
- id: BF-001
  titre: Brute force SSH
  source: auth.log
  condition: echecs_auth >= 10
  fenetre: 60s
  severite: haute
  attack: [T1110.001, T1021.004]
  kill_chain: exploitation
  groupe_par: [src_ip]
  filtre: {service: ssh}
  ioc: [src_ip]
```

Champs optionnels : `exclure` (liste blanche), `description`, `faux_positifs`
et `reponse`, qui sont repris dans le rapport.

Métriques utilisables dans `condition` (clauses reliées par `et`) :

- sur la fenêtre : `occurrences`, `echecs_auth`, `succes_auth`,
  `utilisateurs_distincts`, `ports_distincts`, `hotes_distincts` ;
- par événement : `entropie_dns`, `longueur_sous_domaine`, `longueur_requete_dns`.

Les conditions sont lues par une grammaire stricte, **sans `eval`**. Une faute
de frappe produit une erreur claire au lieu d'une règle muette. Pour vérifier :

```bash
pyhunter rules validate -r rules/
```

### Règles livrées

| Règle | Cible | Seuil | ATT&CK |
|---|---|---|---|
| `SCAN-001` | scan SYN | ≥ 20 ports en 10 s | T1046 |
| `BF-001` | brute force SSH | ≥ 10 échecs en 60 s | T1110.001 |
| `BF-002` | brute force RDP/Windows | ≥ 10 × 4625 (type 3 ou 10) en 60 s | T1110.001, T1021.001 |
| `BF-003` | password spraying | ≥ 8 comptes en 10 min | T1110.003 |
| `DNS-001` | tunnel DNS | entropie ≥ 3,5 et sous-domaine ≥ 20 car., ×10 en 5 min | T1071.004 |

---

## Référence de la ligne de commande

```text
pyhunter analyze   --pcap F --authlog F --evtx F   (chacune répétable)
                   -r/--rules DOSSIER   -o/--out DOSSIER
                   --offline | --no-enrich
                   --year AAAA --tz Zone/Ville      (syslog sans année ni fuseau)
                   -v | -vv
pyhunter rules     list | validate
pyhunter cache     stats | clear
```

Configuration facultative : copiez `config/pyhunter.example.yaml` vers `./pyhunter.yaml`.

## VirusTotal, sans fuite de clé

```bash
export VT_API_KEY="..."        # PowerShell : $env:VT_API_KEY = "..."
```

- La clé ne passe **jamais** par le code, les règles ou la configuration, seulement par l'environnement.
- Sans clé, tout fonctionne : les IOC sont marqués « non configuré ».
- L'outil respecte la limite gratuite (4 req/min, appels espacés de 15 s), avec 3 tentatives sur 429/5xx.
- Les IP privées et les domaines réservés (`.test`, `.lab`, `.local`…) ne quittent jamais la machine.
- `--offline` rejoue uniquement depuis le cache : pratique pour une démo sans réseau.

---

## Qualité

```bash
pip install -e ".[dev]"
pytest -q
```

Les 75 tests visent surtout les cas limites : seuil juste au-dessous et juste au-dessus,
tentatives trop lentes, changement d'année dans syslog, lignes `message repeated`,
cache expiré, API indisponible. Un test vérifie aussi qu'un nom d'utilisateur
`<script>` injecté dans un journal reste inoffensif dans le rapport HTML, et un
dernier test rejoue le scénario complet de bout en bout.

## Organisation du dépôt

| Dossier | Contenu |
|---|---|
| `pyhunter/ingest/` | analyseurs PCAP, auth.log, EVTX |
| `pyhunter/detection/` | règles, moteur à fenêtre glissante, corrélation |
| `pyhunter/enrich/` | client VirusTotal et cache SQLite |
| `pyhunter/report/` | rapports JSON et HTML (Jinja2) |
| `rules/` | règles de détection YAML |
| `samples/` | jeu de données de laboratoire et scénario |
| `scripts/` | générateur de données synthétiques |
| `exemple_rapport/` | rapport produit sur le scénario |
| `tests/` | suite pytest |

## ⚠️ Usage

Projet pédagogique (module CyberOps). Toutes les données sont synthétiques ou
issues d'un laboratoire isolé. N'analysez que des systèmes sur lesquels vous avez
une autorisation explicite.
