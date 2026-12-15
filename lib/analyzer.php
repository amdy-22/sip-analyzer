<?php
// ---------------------------------------------------------------------------
// Décodage (via le script Python) et analyse des dialogues SIP.
// ---------------------------------------------------------------------------
require_once __DIR__ . '/sip_codes.php';

// ---------- Utilitaires -------------------------------------------------------

function h($s): string
{
    return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
}

function fmt_time(float $ts, bool $withDate = false): string
{
    $sec = (int)floor($ts);
    $ms = (int)round(($ts - $sec) * 1000);
    if ($ms === 1000) { $sec++; $ms = 0; }
    return date($withDate ? 'Y-m-d H:i:s' : 'H:i:s', $sec) . sprintf('.%03d', $ms);
}

function fmt_dur(?float $s): string
{
    if ($s === null) return '-';
    if ($s < 60) return number_format($s, 3, ',', ' ') . ' s';
    $m = intdiv((int)$s, 60);
    return sprintf('%d min %02d s', $m, (int)$s % 60);
}

function load_aliases(): array
{
    if (!is_file(ALIASES_FILE)) return [];
    $a = json_decode((string)file_get_contents(ALIASES_FILE), true);
    return is_array($a) ? $a : [];
}

function node_label(string $ip, array $aliases): string
{
    return $aliases[$ip] ?? $ip;
}

function msg_label(array $m): string
{
    if ($m['is_request']) {
        $l = $m['method'];
    } else {
        $l = $m['status'] . ' ' . ($m['reason_phrase'] ?: sip_code_label($m['status']));
        if ($m['cseq_method'] !== 'INVITE') $l .= ' (' . $m['cseq_method'] . ')';
    }
    if ($m['has_sdp']) $l .= ' + SDP';
    return $l;
}

function msg_class(array $m): string
{
    if ($m['is_request']) return 'req';
    $c = intdiv($m['status'], 100);
    return [1 => 'r1xx', 2 => 'r2xx', 3 => 'r3xx'][$c] ?? 'rerr';
}

// ---------- Décodage ----------------------------------------------------------

/** Lance le décodeur Python. Renvoie null si OK, sinon le message d'erreur. */
function run_decoder(string $pcap, string $json): ?string
{
    $cmd = [PYTHON_BIN, DECODER, $pcap, $json];
    $proc = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) {
        return 'Impossible de lancer Python (vérifie PYTHON_BIN dans config.php).';
    }
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($proc);
    if ($code !== 0 || !is_file($json)) {
        $decoded = json_decode((string)$out, true);
        return $decoded['error'] ?? trim($err ?: $out) ?: "Le décodeur a échoué (code $code).";
    }
    return null;
}

// ---------- Regroupement par dialogue ----------------------------------------

function group_calls(array $messages): array
{
    $calls = [];
    foreach ($messages as $m) {
        $cid = $m['call_id'] !== '' ? $m['call_id'] : '(sans Call-ID)';
        $calls[$cid][] = $m;
    }
    foreach ($calls as &$msgs) {
        usort($msgs, fn($a, $b) => [$a['ts'], $a['frame']] <=> [$b['ts'], $b['frame']]);
    }
    unset($msgs);
    uasort($calls, fn($a, $b) => $a[0]['ts'] <=> $b[0]['ts']);
    $out = [];
    foreach ($calls as $cid => $msgs) {
        $key = substr(md5($cid), 0, 10);
        $out[$key] = analyze_call($cid, $msgs);
    }
    return $out;
}

// ---------- Analyse d'un dialogue ---------------------------------------------

function analyze_call(string $callId, array $msgs): array
{
    $anomalies = [];
    $add = function (string $sev, string $title, string $detail, array $frames = []) use (&$anomalies) {
        $anomalies[] = compact('sev', 'title', 'detail', 'frames');
    };

    // 1. Repérage des retransmissions
    $seen = [];
    foreach ($msgs as &$m) {
        $key = implode('|', [$m['src'], $m['dst'], $m['is_request'] ? $m['method'] : $m['status'],
                             $m['cseq_num'], $m['cseq_method']]);
        $m['retrans'] = isset($seen[$key]);
        $seen[$key] = true;
    }
    unset($m);

    // 2. Transactions : chaque requête (hors ACK) et ses réponses
    $tx = [];
    foreach ($msgs as $i => $m) {
        if (!$m['is_request'] || $m['method'] === 'ACK' || $m['retrans']) continue;
        $resp = array_values(array_filter($msgs, fn($r) =>
            !$r['is_request'] && !$r['retrans'] && $r['cseq_num'] === $m['cseq_num']
            && $r['cseq_method'] === $m['method'] && $r['src'] === $m['dst']));
        $final = null;
        foreach ($resp as $r) {
            if ($r['status'] >= 200) { $final = $r; break; }
        }
        $retrans = count(array_filter($msgs, fn($x) => $x['is_request'] && $x['retrans']
            && $x['method'] === $m['method'] && $x['cseq_num'] === $m['cseq_num']));
        $tx[] = ['req' => $m, 'responses' => $resp, 'final' => $final, 'retrans' => $retrans];
    }

    foreach ($tx as $t) {
        $r = $t['req'];
        if ($t['retrans'] > 0) {
            $add('warning', "{$r['method']} retransmis {$t['retrans']} fois",
                'Le saut suivant n\'a pas répondu assez vite (temporisateur T1 = 500 ms par défaut). '
                . 'Possible perte de paquets, surcharge ou mauvais routage du retour.', [$r['frame']]);
        }
        if (!$t['responses']) {
            $add($r['method'] === 'INVITE' ? 'error' : 'warning', "{$r['method']} sans aucune réponse",
                'Aucune réponse visible dans la capture : équipement distant injoignable, filtrage, '
                . 'ou réponse partie par un autre chemin que celui capturé.', [$r['frame']]);
            continue;
        }
        $delay = $t['responses'][0]['ts'] - $r['ts'];
        if ($delay > RESPONSE_WARN) {
            $add('warning', "Réponse lente au {$r['method']}",
                'Première réponse reçue après ' . fmt_dur($delay) . '.',
                [$r['frame'], $t['responses'][0]['frame']]);
        }
        $f = $t['final'];
        if ($r['method'] !== 'INVITE' && $f && $f['status'] >= 400) {
            $sev = in_array($f['status'], [401, 407], true) ? 'info' : 'error';
            $add($sev, "{$f['status']} {$f['reason_phrase']} sur {$r['method']}",
                sip_code_explain($f['status']), [$f['frame']]);
        }
    }

    // 3. Synthèse de l'appel (si INVITE)
    $summary = [
        'call_id' => $callId, 'type' => $msgs[0]['cseq_method'] ?: ($msgs[0]['method'] ?: '?'),
        'start' => $msgs[0]['ts'], 'end' => end($msgs)['ts'],
        'from' => $msgs[0]['from_user'], 'to' => $msgs[0]['to_user'],
        'caller' => $msgs[0]['src'], 'callee' => $msgs[0]['dst'],
        'outcome' => '', 'outcome_sev' => 'info', 'final' => null, 'q850' => [],
        'pdd' => null, 'ring' => null, 'talk' => null, 'released_by' => '',
        'codecs_offer' => [], 'codecs_answer' => [],
    ];

    $invTx = array_values(array_filter($tx, fn($t) => $t['req']['method'] === 'INVITE'
                                                    && $t['req']['to_tag'] === ''));
    if ($invTx) {
        // En cas de 401/407, l'appel réel est l'INVITE ré-émis avec authentification
        $it = $invTx[0];
        foreach ($invTx as $t) {
            $it = $t;
            if (!$t['final'] || !in_array($t['final']['status'], [401, 407], true)) break;
        }
        analyze_invite($it, $msgs, $summary, $add);
    } else {
        $last = end($tx);
        $summary['outcome'] = $last && $last['final']
            ? "{$last['req']['method']} : {$last['final']['status']} {$last['final']['reason_phrase']}"
            : ($last ? "{$last['req']['method']} sans réponse finale" : 'Messages isolés');
        $summary['outcome_sev'] = ($last && $last['final'] && $last['final']['status'] < 300) ? 'ok' : 'warning';
    }

    $rank = ['error' => 0, 'warning' => 1, 'info' => 2];
    usort($anomalies, fn($a, $b) => $rank[$a['sev']] <=> $rank[$b['sev']]);
    $summary['count_err'] = count(array_filter($anomalies, fn($a) => $a['sev'] === 'error'));
    $summary['count_warn'] = count(array_filter($anomalies, fn($a) => $a['sev'] === 'warning'));

    return ['summary' => $summary, 'messages' => $msgs, 'anomalies' => $anomalies];
}

function analyze_invite(array $it, array $msgs, array &$s, callable $add): void
{
    $inv = $it['req'];
    $caller = $inv['src'];
    $s['caller'] = $caller;
    $s['callee'] = $inv['dst'];
    $s['from'] = $inv['from_user'];
    $s['to'] = $inv['to_user'];
    $s['type'] = 'INVITE';
    $t0 = $inv['ts'];

    $first18x = $t180 = $tAnswer = null;
    foreach ($it['responses'] as $r) {
        if (in_array($r['status'], [180, 181, 182, 183], true) && $first18x === null) $first18x = $r;
        if ($r['status'] === 180 && $t180 === null) $t180 = $r['ts'];
        if ($r['status'] === 183 && $r['has_sdp']) {
            $add('info', 'Early media (183 + SDP)',
                'Le réseau distant ouvre le flux média avant la réponse : tonalité de retour ou annonce '
                . 'jouée par le réseau.', [$r['frame']]);
        }
    }
    if ($first18x) {
        $s['pdd'] = $first18x['ts'] - $t0;
        if ($s['pdd'] > PDD_WARN) {
            $add('warning', 'Post Dial Delay élevé',
                'Le premier ' . $first18x['status'] . ' arrive ' . fmt_dur($s['pdd'])
                . ' après l\'INVITE. Sur un appel international, regarder le temps de traversée des transitaires.',
                [$inv['frame'], $first18x['frame']]);
        }
    }

    // Codecs proposés et retenus
    if ($inv['sdp']) $s['codecs_offer'] = sdp_codecs($inv['sdp']);
    foreach ($it['responses'] as $r) {
        if ($r['sdp']) { $s['codecs_answer'] = sdp_codecs($r['sdp']); }
    }

    $f = $it['final'];
    $s['final'] = $f ? $f['status'] : null;
    $ringStart = $t180 ?? ($first18x['ts'] ?? null);

    // Fin d'appel : CANCEL ou BYE
    $cancel = $bye = null;
    foreach ($msgs as $m) {
        if (!$m['is_request'] || $m['retrans']) continue;
        if ($m['method'] === 'CANCEL' && !$cancel) $cancel = $m;
        if ($m['method'] === 'BYE' && !$bye) $bye = $m;
    }
    foreach ([$f, $bye, $cancel] as $x) {
        if ($x && $x['reason_header']) $s['q850'] = array_merge($s['q850'], q850_from_reason($x['reason_header']));
    }

    if ($f && $f['status'] >= 200 && $f['status'] < 300) {
        $tAnswer = $f['ts'];
        $s['ring'] = $ringStart !== null ? $tAnswer - $ringStart : null;
        if ($bye) {
            $s['talk'] = $bye['ts'] - $tAnswer;
            $s['released_by'] = $bye['src'] === $caller ? 'appelant' : 'appelé';
            $s['outcome'] = 'Appel répondu, raccroché par l\'' . $s['released_by'];
        } else {
            $s['outcome'] = 'Appel répondu (fin non capturée)';
        }
        $s['outcome_sev'] = 'ok';
        $ack = array_filter($msgs, fn($m) => $m['is_request'] && $m['method'] === 'ACK'
                                           && $m['cseq_num'] === $inv['cseq_num']);
        if (!$ack) {
            $add('error', '200 OK sans ACK',
                'L\'appelant n\'a pas acquitté le 200 OK : l\'appel sera coupé au bout d\'environ 32 s (timer H).',
                [$f['frame']]);
        }
        return;
    }

    if ($f && $f['status'] === 487) {
        $by = null;
        if ($cancel && $cancel['src'] === $caller && $cancel['ts'] <= $f['ts']) $by = $cancel;
        elseif ($bye && $bye['src'] === $caller && $bye['ts'] <= $f['ts']) $by = $bye;
        if ($by) {
            $s['ring'] = $ringStart !== null ? $by['ts'] - $ringStart : null;
            $s['released_by'] = 'appelant';
            $s['outcome'] = 'Abandon par l\'appelant avant réponse';
            $s['outcome_sev'] = 'info';
            $detail = 'L\'appelant a raccroché après ' . fmt_dur($s['ring']) . ' de sonnerie, sans réponse de l\'appelé. '
                . 'Le 487 est la conséquence normale de cette annulation, pas une panne.';
            if ($by['method'] === 'BYE') {
                $detail .= ' À noter : l\'annulation passe par un BYE en early dialog et non par un CANCEL. '
                    . 'La RFC 3261 (§15) l\'autorise côté appelant, mais certains équipements le gèrent mal.';
            }
            $add('info', 'Appel abandonné (487 attendu)', $detail, [$by['frame'], $f['frame']]);
            return;
        }
    }

    if ($f) {
        $code = $f['status'];
        $s['ring'] = $ringStart !== null ? $f['ts'] - $ringStart : null;
        $s['outcome'] = "Échec : $code " . ($f['reason_phrase'] ?: sip_code_label($code));
        $userSide = [486, 600, 603, 480, 487];
        $s['outcome_sev'] = in_array($code, $userSide, true) ? 'warning' : 'error';
        $detail = sip_code_explain($code);
        foreach ($s['q850'] as $q) $detail .= " Cause Q.850 {$q['cause']} : {$q['text']}.";
        $add($s['outcome_sev'], "$code " . ($f['reason_phrase'] ?: sip_code_label($code)), $detail, [$f['frame']]);
        return;
    }

    if ($cancel) {
        $s['outcome'] = 'Annulé par CANCEL (réponse finale non capturée)';
        $s['outcome_sev'] = 'warning';
    } elseif (!$it['responses']) {
        $s['outcome'] = 'Aucune réponse à l\'INVITE';
        $s['outcome_sev'] = 'error';
    } else {
        $s['outcome'] = 'Sans réponse finale dans la capture';
        $s['outcome_sev'] = 'warning';
        $add('warning', 'INVITE sans réponse finale',
            'La capture s\'arrête avant la fin de l\'établissement, ou la réponse finale n\'est pas passée par le point de capture.',
            [$inv['frame']]);
    }
}

function sdp_codecs(array $sdp): array
{
    $out = [];
    foreach ($sdp['media'] as $m) {
        foreach ($m['codecs'] as $c) {
            if (stripos($c, 'telephone-event') === false) $out[] = $c;
        }
    }
    return array_values(array_unique($out));
}

// ---------- Stockage des analyses ---------------------------------------------

function list_analyses(): array
{
    $out = [];
    foreach (glob(RESULT_DIR . '/*.meta.json') ?: [] as $f) {
        $meta = json_decode((string)file_get_contents($f), true);
        if ($meta) $out[] = $meta;
    }
    usort($out, fn($a, $b) => $b['uploaded'] <=> $a['uploaded']);
    return $out;
}

function load_analysis(string $id): ?array
{
    if (!preg_match('/^[a-f0-9]{16}$/', $id)) return null;
    $json = RESULT_DIR . "/$id.json";
    $meta = RESULT_DIR . "/$id.meta.json";
    if (!is_file($json) || !is_file($meta)) return null;
    $data = json_decode((string)file_get_contents($json), true);
    if (!$data) return null;
    $data['meta'] = json_decode((string)file_get_contents($meta), true);
    return $data;
}
