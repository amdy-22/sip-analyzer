<?php
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/lib/analyzer.php';
require_once __DIR__ . '/lib/ladder.php';

foreach ([UPLOAD_DIR, RESULT_DIR] as $d) {
    if (!is_dir($d)) mkdir($d, 0775, true);
}

$error = null;

// ---------- Réception d'une capture ------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['pcap'])) {
    $f = $_FILES['pcap'];
    $ext = strtolower(pathinfo($f['name'], PATHINFO_EXTENSION));
    if ($f['error'] !== UPLOAD_ERR_OK) {
        $error = $f['error'] === UPLOAD_ERR_INI_SIZE || $f['error'] === UPLOAD_ERR_FORM_SIZE
            ? 'Fichier trop volumineux (voir upload_max_filesize dans php.ini).'
            : 'Échec de l\'envoi du fichier (code ' . $f['error'] . ').';
    } elseif (!in_array($ext, ['pcap', 'pcapng', 'cap'], true)) {
        $error = 'Extension non acceptée : .pcap, .pcapng ou .cap uniquement.';
    } elseif ($f['size'] > MAX_UPLOAD_MB * 1024 * 1024) {
        $error = 'Fichier supérieur à ' . MAX_UPLOAD_MB . ' Mo.';
    } else {
        $magic = bin2hex((string)file_get_contents($f['tmp_name'], false, null, 0, 4));
        if (!in_array($magic, ['d4c3b2a1', 'a1b2c3d4', '4d3cb2a1', 'a1b23c4d', '0a0d0d0a'], true)) {
            $error = 'Ce fichier n\'est pas une capture pcap/pcapng valide.';
        } else {
            $id = bin2hex(random_bytes(8));
            $pcap = UPLOAD_DIR . "/$id.$ext";
            move_uploaded_file($f['tmp_name'], $pcap);
            $error = run_decoder($pcap, RESULT_DIR . "/$id.json");
            if ($error === null) {
                file_put_contents(RESULT_DIR . "/$id.meta.json", json_encode([
                    'id' => $id, 'name' => $f['name'], 'size' => $f['size'], 'uploaded' => time(),
                ], JSON_UNESCAPED_UNICODE));
                header("Location: ?id=$id");
                exit;
            }
        }
    }
}

// ---------- Suppression d'une analyse ----------------------------------------
if (isset($_POST['delete']) && preg_match('/^[a-f0-9]{16}$/', $_POST['delete'])) {
    foreach (array_merge(glob(UPLOAD_DIR . "/{$_POST['delete']}.*") ?: [], glob(RESULT_DIR . "/{$_POST['delete']}*") ?: []) as $f) {
        unlink($f);
    }
    header('Location: ./');
    exit;
}

$id = $_GET['id'] ?? '';
$callKey = $_GET['call'] ?? '';
$q = trim($_GET['q'] ?? '');
$analysis = $id ? load_analysis($id) : null;
$aliases = load_aliases();
$calls = $analysis ? group_calls($analysis['messages']) : [];

if ($q !== '') {
    $calls = array_filter($calls, function ($c) use ($q) {
        $s = $c['summary'];
        foreach ($c['messages'] as $m) {
            if (stripos($m['from_user'] . ' ' . $m['to_user'] . ' ' . $m['pai'] . ' ' . $m['call_id'], $q) !== false) return true;
        }
        return false;
    });
}

$sevLabel = ['ok' => 'OK', 'info' => 'Info', 'warning' => 'Attention', 'error' => 'Erreur'];
?>
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Analyseur SIP<?= $analysis ? ' · ' . h($analysis['meta']['name']) : '' ?></title>
<link rel="stylesheet" href="assets/style.css">
</head>
<body>
<header class="top">
    <a class="brand" href="./">Analyseur SIP <span>V1</span></a>
    <?php if ($analysis): ?>
        <nav class="crumbs">
            <a href="?id=<?= h($id) ?>"><?= h($analysis['meta']['name']) ?></a>
            <?php if ($callKey && isset($calls[$callKey])): ?> › <span>Dialogue</span><?php endif; ?>
        </nav>
    <?php endif; ?>
</header>

<main>
<?php if ($error): ?>
    <div class="alert error"><?= h($error) ?></div>
<?php endif; ?>

<?php if (!$analysis): ?>
    <!-- ================= Accueil ================= -->
    <section class="card">
        <h1>Analyser une capture</h1>
        <p class="muted">Dépose un fichier .pcap ou .pcapng (tcpdump, Wireshark). Les messages SIP sont regroupés par
            Call-ID, puis chaque dialogue est représenté en diagramme de séquence avec ses anomalies.</p>
        <form method="post" enctype="multipart/form-data" class="upload">
            <input type="file" name="pcap" accept=".pcap,.pcapng,.cap" required>
            <button type="submit">Analyser</button>
        </form>
    </section>

    <?php $hist = list_analyses(); if ($hist): ?>
    <section class="card">
        <h2>Analyses récentes</h2>
        <table>
            <thead><tr><th>Fichier</th><th>Taille</th><th>Analysé le</th><th></th></tr></thead>
            <tbody>
            <?php foreach ($hist as $a): ?>
                <tr>
                    <td><a href="?id=<?= h($a['id']) ?>"><?= h($a['name']) ?></a></td>
                    <td><?= number_format($a['size'] / 1024, 1, ',', ' ') ?> Ko</td>
                    <td><?= date('d/m/Y H:i', $a['uploaded']) ?></td>
                    <td class="right">
                        <form method="post" onsubmit="return confirm('Supprimer cette analyse ?')">
                            <button class="link danger" name="delete" value="<?= h($a['id']) ?>">Supprimer</button>
                        </form>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </section>
    <?php endif; ?>

<?php elseif ($callKey && isset($calls[$callKey])): ?>
    <!-- ================= Détail d'un dialogue ================= -->
    <?php
    $c = $calls[$callKey];
    $s = $c['summary'];
    $flagFrames = [];
    foreach ($c['anomalies'] as $a) {
        if ($a['sev'] !== 'info') $flagFrames = array_merge($flagFrames, $a['frames']);
    }
    ?>
    <section class="card summary">
        <div class="summary-head">
            <div>
                <h1><?= h($s['from'] ?: '?') ?> → <?= h($s['to'] ?: '?') ?></h1>
                <p class="muted mono"><?= h($s['call_id']) ?></p>
            </div>
            <span class="badge <?= h($s['outcome_sev']) ?>"><?= h($s['outcome']) ?></span>
        </div>
        <dl class="kpis">
            <div><dt>Début</dt><dd><?= fmt_time($s['start'], true) ?></dd></div>
            <div><dt>Appelant</dt><dd><?= h(node_label($s['caller'], $aliases)) ?></dd></div>
            <div><dt>Appelé</dt><dd><?= h(node_label($s['callee'], $aliases)) ?></dd></div>
            <?php if ($s['type'] === 'INVITE'): ?>
                <div><dt>Post Dial Delay</dt><dd><?= fmt_dur($s['pdd']) ?></dd></div>
                <div><dt>Sonnerie</dt><dd><?= fmt_dur($s['ring']) ?></dd></div>
                <div><dt>Conversation</dt><dd><?= fmt_dur($s['talk']) ?></dd></div>
                <div><dt>Codecs proposés</dt><dd><?= h(implode(', ', $s['codecs_offer']) ?: '-') ?></dd></div>
                <div><dt>Codecs retenus</dt><dd><?= h(implode(', ', $s['codecs_answer']) ?: '-') ?></dd></div>
            <?php endif; ?>
            <div><dt>Durée totale</dt><dd><?= fmt_dur($s['end'] - $s['start']) ?></dd></div>
            <?php foreach ($s['q850'] as $qc): ?>
                <div><dt>Cause Q.850</dt><dd><?= (int)$qc['cause'] ?> : <?= h($qc['text']) ?></dd></div>
            <?php endforeach; ?>
        </dl>
    </section>

    <?php if ($c['anomalies']): ?>
    <section class="card">
        <h2>Diagnostic</h2>
        <ul class="anomalies">
        <?php foreach ($c['anomalies'] as $a): ?>
            <li class="<?= h($a['sev']) ?>">
                <span class="badge <?= h($a['sev']) ?>"><?= h($sevLabel[$a['sev']]) ?></span>
                <div>
                    <strong><?= h($a['title']) ?></strong>
                    <p><?= h($a['detail']) ?></p>
                    <?php if ($a['frames']): ?>
                        <p class="muted small">Trames :
                        <?php foreach (array_unique($a['frames']) as $fr): ?>
                            <a href="#msg-<?= (int)$fr ?>">n°<?= (int)$fr ?></a>
                        <?php endforeach; ?></p>
                    <?php endif; ?>
                </div>
            </li>
        <?php endforeach; ?>
        </ul>
    </section>
    <?php endif; ?>

    <section class="card">
        <div class="section-head">
            <h2>Diagramme de séquence</h2>
            <button class="link" onclick="downloadSvg()">Télécharger en SVG</button>
        </div>
        <div class="ladder-wrap" id="ladder"><?= render_ladder($c['messages'], $aliases, $flagFrames) ?></div>
        <p class="muted small">Clique sur une ligne pour voir le message complet.</p>
    </section>

    <section class="card">
        <h2>Messages (<?= count($c['messages']) ?>)</h2>
        <?php foreach ($c['messages'] as $m): ?>
            <details id="msg-<?= (int)$m['frame'] ?>" class="msg">
                <summary>
                    <span class="mono">n°<?= (int)$m['frame'] ?></span>
                    <span class="mono"><?= fmt_time($m['ts']) ?></span>
                    <span class="pill <?= msg_class($m) ?>"><?= h(msg_label($m)) ?></span>
                    <span class="muted"><?= h(node_label($m['src'], $aliases)) ?>:<?= (int)$m['sport'] ?>
                        → <?= h(node_label($m['dst'], $aliases)) ?>:<?= (int)$m['dport'] ?>
                        (<?= h($m['transport']) ?>, <?= (int)$m['size'] ?> o)</span>
                </summary>
                <pre><?= h($m['raw']) ?></pre>
            </details>
        <?php endforeach; ?>
    </section>

<?php else: ?>
    <!-- ================= Liste des dialogues ================= -->
    <section class="card">
        <div class="section-head">
            <div>
                <h1><?= h($analysis['meta']['name']) ?></h1>
                <p class="muted"><?= (int)$analysis['packets_total'] ?> paquets, <?= (int)$analysis['sip_count'] ?>
                    messages SIP, <?= count(group_calls($analysis['messages'])) ?> dialogues</p>
            </div>
            <form method="get" class="search">
                <input type="hidden" name="id" value="<?= h($id) ?>">
                <input type="search" name="q" value="<?= h($q) ?>" placeholder="MSISDN, Call-ID…">
                <button type="submit">Filtrer</button>
            </form>
        </div>

        <?php if (!$calls): ?>
            <p class="muted"><?= $q !== '' ? 'Aucun dialogue ne correspond au filtre.' : 'Aucun message SIP trouvé dans cette capture.' ?></p>
        <?php else: ?>
        <table class="calls">
            <thead><tr>
                <th>Début</th><th>Type</th><th>De</th><th>Vers</th><th>Résultat</th>
                <th>PDD</th><th>Conversation</th><th>Anomalies</th><th>Msg</th>
            </tr></thead>
            <tbody>
            <?php foreach ($calls as $key => $c): $s = $c['summary']; ?>
                <tr onclick="location.href='?id=<?= h($id) ?>&call=<?= h($key) ?>'">
                    <td class="mono"><?= fmt_time($s['start']) ?></td>
                    <td><?= h($s['type']) ?></td>
                    <td class="mono"><?= h($s['from']) ?></td>
                    <td class="mono"><?= h($s['to']) ?></td>
                    <td><span class="badge <?= h($s['outcome_sev']) ?>"><?= h($s['outcome']) ?></span></td>
                    <td><?= fmt_dur($s['pdd']) ?></td>
                    <td><?= fmt_dur($s['talk']) ?></td>
                    <td>
                        <?php if ($s['count_err']): ?><span class="count error"><?= $s['count_err'] ?></span><?php endif; ?>
                        <?php if ($s['count_warn']): ?><span class="count warning"><?= $s['count_warn'] ?></span><?php endif; ?>
                        <?php if (!$s['count_err'] && !$s['count_warn']): ?><span class="muted">-</span><?php endif; ?>
                    </td>
                    <td><?= count($c['messages']) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
        <?php endif; ?>
    </section>
<?php endif; ?>
</main>

<script>
function downloadSvg() {
    const svg = document.querySelector('#ladder svg').cloneNode(true);
    const style = document.createElement('style');
    style.textContent = [...document.styleSheets].flatMap(s => {
        try { return [...s.cssRules].map(r => r.cssText); } catch (e) { return []; }
    }).filter(t => /ladder|\.arrow|\.lbl|\.node|\.lifeline|\.t-|\.frame|\.flag|\.row-hit|\.r[123e]|\.req|\.retrans/.test(t)).join('\n');
    svg.insertBefore(style, svg.firstChild);
    const blob = new Blob([new XMLSerializer().serializeToString(svg)], {type: 'image/svg+xml'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'diagramme-sip.svg';
    a.click();
}
// Ouvre automatiquement le message ciblé par un clic sur le diagramme
function openTarget() {
    const el = location.hash && document.querySelector(location.hash);
    if (el && el.tagName === 'DETAILS') el.open = true;
}
window.addEventListener('hashchange', openTarget);
openTarget();
</script>
</body>
</html>
