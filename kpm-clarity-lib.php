<?php
// KPM: Microsoft Clarity numbers for the owner app (Reports tab). Uses Clarity's Data Export API with the token the
// owner pastes in the app (stored in ../kpm-data/admin.json, never shown again). Clarity allows 10 calls a day and
// only the last 1-3 days, so the hourly cron fetches once a day (6 AM IST) and keeps a daily history here.
// Included by kpm-admin.php and kpm-cron.php; blocked from the web by .htaccess.
if (!function_exists('kpm_clarity_fetch')) {
function kpm_clarity_fetch($dir) {
  $cfg = is_file("$dir/admin.json") ? (json_decode((string)file_get_contents("$dir/admin.json"), true) ?: []) : [];
  $tok = $cfg['clarity_token'] ?? '';
  if ($tok === '' || !function_exists('curl_init')) return [false, 'No Clarity token yet.'];
  // Clarity answers 400 for some requests without a breakdown; try plain first, then with dimension1.
  $why = '';
  foreach (['', '&dimension1=Device'] as $extra) {
    $c = curl_init('https://www.clarity.ms/export-data/api/v1/project-live-insights?numOfDays=1' . $extra);
    curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 20, CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $tok, 'Accept: application/json']]);
    $body = curl_exec($c); $code = (int)curl_getinfo($c, CURLINFO_HTTP_CODE); curl_close($c);
    $j = json_decode((string)$body, true);
    if ($code === 200 && is_array($j)) break;
    $why = 'Clarity said ' . $code . ($code === 401 || $code === 403 ? ' (token wrong or expired)' : ($code === 429 ? ' (too many tries today, try tomorrow)' : '')) . ': ' . substr(preg_replace('/\s+/', ' ', strip_tags((string)$body)), 0, 160);
    if ($code !== 400) break;
  }
  if ($code !== 200 || !is_array($j)) return [false, $why];
  $m = [];
  foreach ($j as $row) if (isset($row['metricName'])) $m[$row['metricName']] = $row['information'] ?? [];
  $f = "$dir/clarity-daily.json";
  $all = is_file($f) ? (json_decode((string)file_get_contents($f), true) ?: []) : [];
  $all[date('Y-m-d')] = ['t' => date('c'), 'm' => $m];
  ksort($all); $all = array_slice($all, -90, null, true);
  file_put_contents($f, json_encode($all, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX); @chmod($f, 0600);
  return [true, 'Updated.'];
}
/** First value of a numeric field in a Clarity metric, or null. */
function kpm_cm($m, $metric, $keys) {
  $info = $m[$metric][0] ?? null; if (!is_array($info)) return null;
  foreach ((array)$keys as $k) if (isset($info[$k]) && is_numeric($info[$k])) return +$info[$k];
  return null;
}
}
