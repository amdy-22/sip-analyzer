# Analyseur SIP (V1)

Outil web local qui lit une capture .pcap / .pcapng, regroupe les messages SIP par Call-ID,
dessine le diagramme de séquence de chaque dialogue et signale les anomalies.

## Installation sous WAMP

1. Copie le dossier `sip-analyzer` dans `C:\wamp64\www\`.
2. Vérifie que Python 3 est accessible : `python --version` dans un terminal.
   Si la commande n'est pas trouvée, mets le chemin complet de `python.exe` dans `PYTHON_BIN` (fichier `config.php`).
3. Ouvre `http://localhost/sip-analyzer/`.

Aucune bibliothèque à installer : le décodeur Python lit lui-même les fichiers de capture
(ni tshark ni scapy ne sont nécessaires).

Pour les grosses captures, augmente dans `php.ini` : `upload_max_filesize`, `post_max_size`
et la constante `MAX_UPLOAD_MB` de `config.php`.

## Tester sans capture réelle

Le dossier `samples/` contient :
- `reference_trace.pcap` : reproduction de la trace de référence (INVITE, 183, PRACK, 180, BYE en early dialog, 487) ;
- `mixed_cases.pcapng` : un appel répondu (INVITE fragmenté), un échec 503 avec cause Q.850 34 et retransmission, un INVITE sans réponse.

## Personnaliser

- `aliases.json` : nom lisible pour chaque IP (ex. `"10.0.0.5": "SBC-HQ"`).
- `lib/sip_codes.php` : explications des codes SIP et des causes Q.850. Enrichis-les avec ton expérience terrain.
- `config.php` : fuseau horaire, seuils de PDD et de délai de réponse.

## Structure

```
index.php              interface (upload, liste des dialogues, détail)
config.php             réglages
aliases.json           alias des IP
decoder/sip_decode.py  lecture pcap/pcapng + extraction SIP -> JSON
lib/analyzer.php       regroupement, retransmissions, transactions, diagnostic
lib/ladder.php         diagramme de séquence en SVG
lib/sip_codes.php      tables SIP et Q.850
data/                  captures envoyées et résultats (protégé par .htaccess)
```

Le décodeur peut aussi s'utiliser seul :
`python decoder/sip_decode.py capture.pcap resultat.json`

## Limites de la V1

- SIP uniquement (UDP et TCP non chiffré ; pas de TLS).
- Ports non standard pris en charge, la détection se fait sur le contenu du message.
- Un message SIP découpé sur plusieurs segments TCP n'est pas réassemblé.

## Feuille de route

- V2 : Diameter (Session-Id, Result-Code, requêtes sans réponse)
- V3 : GTP-C puis NGAP/NAS
- V4 : alias éditables dans l'interface, export PDF, corrélation SIP / Diameter Rx

## Nommer les équipements (alias)

Par défaut, l'analyseur affiche les adresses IP brutes. Pour leur donner un nom dans le diagramme d'échange, copie le modèle puis adapte-le :

```bash
cp aliases.example.json aliases.json
```

`aliases.json` n'est pas versionné : il reste sur ta machine, avec les vraies adresses de tes équipements.

## Captures d'exemple

Le dossier `samples/` contient deux captures synthétiques pour tester l'outil :

- `reference_trace.pcap` : appel avec 183 Session Progress, PRACK (100rel) puis libération ;
- `mixed_cases.pcapng` : appel abouti avec INVITE fragmenté au niveau IP, échec 503 (Q.850 cause 34) et absence de réponse avec retransmissions.

Toutes les adresses utilisent des plages réservées (203.0.113.0/24 de la RFC 5737 et 192.168.0.0/16) et les numéros sont fictifs.
