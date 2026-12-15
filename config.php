<?php
// ---------------------------------------------------------------------------
// Configuration de l'analyseur SIP
// ---------------------------------------------------------------------------

// Commande Python. Sous Windows/WAMP : 'python' (ou le chemin complet,
// ex. 'C:\\Users\\Alex\\AppData\\Local\\Programs\\Python\\Python312\\python.exe').
const PYTHON_BIN = PHP_OS_FAMILY === 'Windows' ? 'python' : 'python3';

// Fuseau horaire d'affichage des horodatages (comme Wireshark sur ton PC)
const DISPLAY_TZ = 'Africa/Porto-Novo';

// Taille max d'une capture envoyée (Mo). Pense aussi à upload_max_filesize
// et post_max_size dans php.ini.
const MAX_UPLOAD_MB = 50;

// Seuils de diagnostic (secondes)
const PDD_WARN = 5.0;        // Post Dial Delay jugé long
const RESPONSE_WARN = 2.0;   // délai de réponse à une requête jugé long

define('BASE_DIR', __DIR__);
define('DATA_DIR', __DIR__ . '/data');
define('UPLOAD_DIR', DATA_DIR . '/uploads');
define('RESULT_DIR', DATA_DIR . '/results');
define('DECODER', __DIR__ . '/decoder/sip_decode.py');
define('ALIASES_FILE', __DIR__ . '/aliases.json');

date_default_timezone_set(DISPLAY_TZ);
