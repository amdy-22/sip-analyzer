<?php
// ---------------------------------------------------------------------------
// Table d'explication des codes SIP et des causes Q.850.
// Complète-la avec ton expérience terrain : c'est elle qui rend l'outil utile.
// ---------------------------------------------------------------------------

const SIP_CODES = [
    100 => ['Trying', 'Le saut suivant a reçu la requête et la traite.'],
    180 => ['Ringing', 'Le terminal appelé sonne.'],
    181 => ['Call Is Being Forwarded', 'L\'appel est en cours de renvoi.'],
    182 => ['Queued', 'L\'appel est mis en file d\'attente.'],
    183 => ['Session Progress', 'Progression d\'appel, souvent avec SDP pour l\'early media (tonalité de retour, annonce).'],
    200 => ['OK', 'Requête acceptée.'],
    202 => ['Accepted', 'Requête acceptée pour traitement ultérieur (REFER, etc.).'],
    301 => ['Moved Permanently', 'L\'abonné a changé d\'adresse de façon permanente.'],
    302 => ['Moved Temporarily', 'Redirection temporaire, vérifier l\'en-tête Contact.'],
    380 => ['Alternative Service', 'Un service alternatif est proposé.'],
    400 => ['Bad Request', 'Requête mal formée : vérifier la syntaxe (en-têtes, SDP, encodage).'],
    401 => ['Unauthorized', 'Authentification demandée par le registrar ou le serveur (normal au premier essai).'],
    403 => ['Forbidden', 'Refus explicite : droits de l\'appelant, liste noire, numéro non autorisé sur ce trunk.'],
    404 => ['Not Found', 'Numéro inconnu ou non routable chez le destinataire : vérifier la numérotation et les tables de routage.'],
    405 => ['Method Not Allowed', 'Méthode non supportée par le destinataire.'],
    407 => ['Proxy Authentication Required', 'Authentification demandée par un proxy (normal au premier essai).'],
    408 => ['Request Timeout', 'Pas de réponse à temps du saut suivant : lien, routage ou équipement distant à vérifier.'],
    410 => ['Gone', 'Le numéro n\'existe plus.'],
    413 => ['Request Entity Too Large', 'Message trop gros : penser à la fragmentation UDP ou au passage en TCP.'],
    415 => ['Unsupported Media Type', 'Type de contenu non supporté.'],
    416 => ['Unsupported URI Scheme', 'Schéma d\'URI non supporté (tel: au lieu de sip:, etc.).'],
    420 => ['Bad Extension', 'Extension exigée (Require) non supportée par le destinataire.'],
    421 => ['Extension Required', 'Le destinataire exige une extension (souvent 100rel ou timer).'],
    422 => ['Session Interval Too Small', 'Session-Expires trop faible par rapport au Min-SE du destinataire.'],
    423 => ['Interval Too Brief', 'Durée d\'enregistrement trop courte.'],
    480 => ['Temporarily Unavailable', 'Abonné injoignable (éteint, hors couverture, non enregistré).'],
    481 => ['Call/Transaction Does Not Exist', 'Dialogue ou transaction inconnu : souvent un problème de tags ou un équipement redémarré.'],
    482 => ['Loop Detected', 'Boucle de routage détectée.'],
    483 => ['Too Many Hops', 'Max-Forwards épuisé : boucle de routage probable.'],
    484 => ['Address Incomplete', 'Numéro incomplet : vérifier le format (préfixe, indicatif).'],
    485 => ['Ambiguous', 'Adresse ambiguë.'],
    486 => ['Busy Here', 'Abonné occupé.'],
    487 => ['Request Terminated', 'INVITE annulé, en principe suite à un CANCEL (ou un BYE en early dialog) de l\'appelant.'],
    488 => ['Not Acceptable Here', 'Négociation média impossible : codecs ou paramètres SDP incompatibles.'],
    489 => ['Bad Event', 'Événement non supporté (SUBSCRIBE/NOTIFY).'],
    491 => ['Request Pending', 'Collision de re-INVITE en cours.'],
    500 => ['Server Internal Error', 'Erreur interne de l\'équipement distant.'],
    501 => ['Not Implemented', 'Fonction non implémentée par le destinataire.'],
    502 => ['Bad Gateway', 'Le saut suivant a reçu une réponse invalide.'],
    503 => ['Service Unavailable', 'Service indisponible : surcharge, maintenance ou absence de route/circuit. Regarder l\'en-tête Reason.'],
    504 => ['Server Time-out', 'Le serveur n\'a pas obtenu de réponse à temps en aval.'],
    505 => ['Version Not Supported', 'Version SIP non supportée.'],
    513 => ['Message Too Large', 'Message trop gros pour le serveur.'],
    580 => ['Precondition Failure', 'Préconditions (QoS) non satisfaites.'],
    600 => ['Busy Everywhere', 'Abonné occupé sur tous ses terminaux.'],
    603 => ['Decline', 'Appel refusé par l\'appelé.'],
    604 => ['Does Not Exist Anywhere', 'Numéro inexistant.'],
    606 => ['Not Acceptable', 'Session refusée (média ou autre paramètre).'],
];

const Q850_CAUSES = [
    1 => 'Numéro non attribué',
    2 => 'Pas de route vers le réseau de transit',
    3 => 'Pas de route vers la destination',
    16 => 'Libération normale',
    17 => 'Abonné occupé',
    18 => 'Pas de réponse de l\'abonné (pas d\'alerte)',
    19 => 'Pas de réponse (l\'abonné a été alerté)',
    20 => 'Abonné absent',
    21 => 'Appel rejeté',
    22 => 'Numéro changé',
    27 => 'Destination hors service',
    28 => 'Format de numéro invalide',
    29 => 'Service complémentaire rejeté',
    31 => 'Normal, non spécifié',
    34 => 'Aucun circuit ou canal disponible',
    38 => 'Réseau hors service',
    41 => 'Défaillance temporaire',
    42 => 'Encombrement de l\'équipement de commutation',
    44 => 'Circuit ou canal demandé indisponible',
    47 => 'Ressource indisponible, non spécifié',
    50 => 'Service demandé non souscrit',
    57 => 'Capacité support non autorisée',
    58 => 'Capacité support non disponible',
    63 => 'Service ou option non disponible',
    65 => 'Capacité support non implémentée',
    79 => 'Service ou option non implémenté',
    88 => 'Destination incompatible',
    95 => 'Message invalide, non spécifié',
    102 => 'Expiration d\'un temporisateur',
    111 => 'Erreur de protocole, non spécifiée',
    127 => 'Interfonctionnement, non spécifié',
];

function sip_code_label(int $code): string
{
    return SIP_CODES[$code][0] ?? '';
}

function sip_code_explain(int $code): string
{
    if (isset(SIP_CODES[$code])) {
        return SIP_CODES[$code][1];
    }
    $class = intdiv($code, 100);
    return [1 => 'Réponse provisoire.', 2 => 'Succès.', 3 => 'Redirection.',
            4 => 'Erreur côté client (requête).', 5 => 'Erreur côté serveur.',
            6 => 'Échec global.'][$class] ?? 'Code inconnu.';
}

/** Extrait et explique les causes Q.850 d'un en-tête Reason. */
function q850_from_reason(string $reason): array
{
    $out = [];
    if (preg_match_all('/Q\.850\s*;[^,]*?cause\s*=\s*(\d+)/i', $reason, $m)) {
        foreach ($m[1] as $c) {
            $c = (int)$c;
            $out[] = ['cause' => $c, 'text' => Q850_CAUSES[$c] ?? 'Cause non référencée'];
        }
    }
    return $out;
}
