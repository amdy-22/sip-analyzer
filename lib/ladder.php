<?php
// ---------------------------------------------------------------------------
// Génération du diagramme de séquence (ladder diagram) en SVG.
// ---------------------------------------------------------------------------

function render_ladder(array $msgs, array $aliases, array $anomalyFrames = []): string
{
    // Participants dans l'ordre d'apparition
    $nodes = [];
    foreach ($msgs as $m) {
        foreach ([$m['src'], $m['dst']] as $ip) {
            if (!in_array($ip, $nodes, true)) $nodes[] = $ip;
        }
    }
    $timeW = 170;   // colonne des horodatages
    $colW = 300;    // écart entre deux participants
    $top = 70;      // hauteur de l'en-tête
    $rowH = 36;
    $width = $timeW + 60 + $colW * max(1, count($nodes) - 1) + 120;
    $height = $top + $rowH * count($msgs) + 30;
    $x = [];
    foreach ($nodes as $i => $ip) $x[$ip] = $timeW + 60 + $i * $colW;

    $svg = [];
    $svg[] = sprintf('<svg class="ladder" xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">',
        $width, $height, $width, $height);
    $colors = ['req' => '#2563eb', 'r1xx' => '#6b7280', 'r2xx' => '#16a34a', 'r3xx' => '#d97706', 'rerr' => '#dc2626'];
    $defs = '<defs>';
    foreach ($colors as $k => $c) {
        $defs .= sprintf('<marker id="ar-%s" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" '
            . 'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="%s"/></marker>', $k, $c);
    }
    $svg[] = $defs . '</defs>';

    // En-têtes et lignes de vie
    foreach ($nodes as $ip) {
        $label = node_label($ip, $aliases);
        $svg[] = sprintf('<rect class="node" x="%d" y="8" width="200" height="44" rx="6"/>', $x[$ip] - 100);
        $svg[] = sprintf('<text class="node-name" x="%d" y="27" text-anchor="middle">%s</text>', $x[$ip], h($label));
        if ($label !== $ip) {
            $svg[] = sprintf('<text class="node-ip" x="%d" y="44" text-anchor="middle">%s</text>', $x[$ip], h($ip));
        }
        $svg[] = sprintf('<line class="lifeline" x1="%d" y1="52" x2="%d" y2="%d"/>', $x[$ip], $x[$ip], $height - 10);
    }

    $t0 = $msgs[0]['ts'] ?? 0;
    $prev = $t0;
    foreach ($msgs as $i => $m) {
        $y = $top + $i * $rowH + 20;
        $base = msg_class($m);
        $cls = $base . ($m['retrans'] ? ' retrans' : '');
        $x1 = $x[$m['src']];
        $x2 = $x[$m['dst']];
        $delta = $m['ts'] - $prev;
        $prev = $m['ts'];

        $svg[] = sprintf('<a href="#msg-%d">', $m['frame']);
        $svg[] = sprintf('<rect class="row-hit" x="0" y="%d" width="%d" height="%d"/>', $y - 22, $width, $rowH);
        $svg[] = sprintf('<text class="t-abs" x="8" y="%d">%s</text>', $y - 4, fmt_time($m['ts']));
        $svg[] = sprintf('<text class="t-rel" x="8" y="%d">+%s s  (Δ %s)</text>', $y + 9,
            number_format($m['ts'] - $t0, 3, ',', ''), number_format($delta, 3, ',', ''));
        if (in_array($m['frame'], $anomalyFrames, true)) {
            $svg[] = sprintf('<circle class="flag" cx="%d" cy="%d" r="5"/>', $timeW - 8, $y - 4);
        }
        if ($x1 === $x2) {
            $svg[] = sprintf('<path class="arrow %s" d="M%d,%d h40 v12 h-40" fill="none" marker-end="url(#ar-%s)"/>',
                $cls, $x1, $y - 6, $base);
            $tx = $x1 + 50;
            $anchor = 'start';
        } else {
            $svg[] = sprintf('<line class="arrow %s" x1="%d" y1="%d" x2="%d" y2="%d" marker-end="url(#ar-%s)"/>',
                $cls, $x1, $y, $x2 + ($x2 > $x1 ? -2 : 2), $y, $base);
            $tx = ($x1 + $x2) / 2;
            $anchor = 'middle';
        }
        $label = msg_label($m) . ($m['retrans'] ? '  (retransmission)' : '');
        $svg[] = sprintf('<text class="lbl %s" x="%d" y="%d" text-anchor="%s">%s</text>',
            $cls, $tx, $y - 6, $anchor, h($label));
        $svg[] = sprintf('<text class="frame" x="%d" y="%d" text-anchor="%s">n°%d</text>',
            $tx, $y + 12, $anchor, $m['frame']);
        $svg[] = '</a>';
    }
    $svg[] = '</svg>';
    return implode("\n", $svg);
}
