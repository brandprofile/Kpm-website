<?php
// KPM: customer reviews written on the website.
//   GET  -> approved reviews only (first name, place/route, stars, text, month). JSON for /reviews/ and the home page.
//   POST -> a review from a real customer. Only works with the private link from the owner app (Bookings -> Review link),
//           so every review belongs to a real booking. It stays hidden until the owner taps Approve in the app.
// Data: ../kpm-data/reviews.json (outside public_html). No phone numbers are ever sent out.
date_default_timezone_set('Asia/Kolkata');
header('X-Robots-Tag: noindex');
$dir = dirname(__DIR__) . '/kpm-data';
$read = function ($f, $d = []) use ($dir) { $p = "$dir/$f"; if (!is_file($p)) return $d; $j = json_decode((string)file_get_contents($p), true); return is_array($j) ? $j : $d; };
$write = function ($f, $v) use ($dir) { $p = "$dir/$f"; $t = "$p.tmp" . bin2hex(random_bytes(3)); file_put_contents($t, json_encode($v, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX); chmod($t, 0600); rename($t, $p); };
$clean = function ($s, $n) { $s = trim(preg_replace('/[\x00-\x08\x0B-\x1F\x7F<>`]+/u', ' ', (string)$s)); $s = preg_replace('/[ \t]+/u', ' ', $s); $s = preg_replace('/\n{3,}/', "\n\n", $s); return mb_substr($s, 0, $n); };
$out = function ($code, $v) { http_response_code($code); header('Content-Type: application/json; charset=utf-8'); exit(json_encode($v, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)); };

$m = $_SERVER['REQUEST_METHOD'];
if ($m === 'GET' || $m === 'HEAD') {
  header('Cache-Control: public, max-age=300');
  $list = [];
  foreach ($read('reviews.json') as $r) {
    if (($r['status'] ?? '') !== 'ok') continue;
    $list[] = ['name' => $r['name'], 'place' => $r['place'], 'rating' => (int)$r['rating'], 'text' => $r['text'], 'date' => substr($r['ts'], 0, 10)];
  }
  usort($list, function ($a, $b) { return strcmp($b['date'], $a['date']); });
  $n = count($list); $avg = $n ? round(array_sum(array_column($list, 'rating')) / $n, 1) : 0;
  $out(200, ['reviews' => array_slice($list, 0, 60), 'count' => $n, 'avg' => $avg]);
}
if ($m !== 'POST') $out(405, ['ok' => false]);
header('Cache-Control: no-store');
$org = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($org !== '' && !preg_match('#^https://(www\.)?cartransportation\.co\.in$#', $org)) $out(403, ['ok' => false, 'error' => 'origin']);
if (!empty($_POST['website'])) $out(200, ['ok' => true]); // honeypot: bots fill every field

// Rate limit: 6 tries per IP per day
$ipk = hash('sha256', $_SERVER['REMOTE_ADDR'] ?? '0'); $today = date('Y-m-d');
$rl = $read('review-tries.json'); if (($rl['d'] ?? '') !== $today) $rl = ['d' => $today, 'n' => []];
$rl['n'][$ipk] = ($rl['n'][$ipk] ?? 0) + 1; $write('review-tries.json', $rl);
if ($rl['n'][$ipk] > 6) $out(429, ['ok' => false, 'error' => 'Too many tries today. Please WhatsApp us your review.']);

// The link must belong to a real booking
$b = preg_replace('/[^a-f0-9]/', '', (string)($_POST['b'] ?? '')); $k = (string)($_POST['k'] ?? '');
$secret = trim((string)@file_get_contents("$dir/admin-secret"));
if ($b === '' || $secret === '' || !hash_equals(substr(hash_hmac('sha256', 'rev|' . $b, $secret), 0, 20), $k)) $out(403, ['ok' => false, 'error' => 'This review link is not valid. Please ask KPM for a new link.']);
$booking = null; foreach ($read('moves.json') as $mv) if (($mv['id'] ?? '') === $b) $booking = $mv;
if (!$booking) $out(403, ['ok' => false, 'error' => 'This review link is not valid. Please ask KPM for a new link.']);

$rating = (int)($_POST['rating'] ?? 0); $name = $clean($_POST['name'] ?? '', 40); $text = $clean($_POST['text'] ?? '', 800);
if ($rating < 1 || $rating > 5) $out(400, ['ok' => false, 'error' => 'Please choose 1 to 5 stars.']);
if (mb_strlen($name) < 2) $out(400, ['ok' => false, 'error' => 'Please write your name.']);
if (mb_strlen($text) < 10) $out(400, ['ok' => false, 'error' => 'Please write a few words about your experience.']);

$all = $read('reviews.json');
foreach ($all as $r) if (($r['booking'] ?? '') === $b && ($r['status'] ?? '') === 'ok') $out(200, ['ok' => true, 'already' => true]);
$all = array_values(array_filter($all, function ($r) use ($b) { return ($r['booking'] ?? '') !== $b; })); // one review per booking; a new one replaces a pending one
array_unshift($all, ['id' => bin2hex(random_bytes(6)), 'booking' => $b, 'name' => $name, 'place' => $clean($booking['from'] . ' → ' . $booking['to'], 90),
  'car' => $clean($booking['car'] ?? '', 40), 'rating' => $rating, 'text' => $text, 'ts' => date('c'), 'status' => 'pending']);
$write('reviews.json', $all);

// Tell the owner's phone
if (function_exists('fastcgi_finish_request')) { echo json_encode(['ok' => true]); fastcgi_finish_request(); }
$write('notice.json', ['t' => time(), 'title' => '⭐ New review (' . $rating . '/5) from ' . $name, 'body' => mb_substr($text, 0, 120) . "\nOpen the app to approve it."]);
require_once __DIR__ . '/kpm-push-lib.php'; kpm_push_all();
if (!function_exists('fastcgi_finish_request')) $out(200, ['ok' => true]);
