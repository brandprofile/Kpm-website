<?php
// KPM: daily offers, published by Claude with mark's OK (2026-11-29: "10% to 15%", "put offers on daily basis").
// Every day one new offer (a different route or condition each weekday), valid for bookings confirmed that day.
// It is copied once into ../kpm-data/offers.json, so it shows in the owner app (Offers tab) and can be deleted
// there; a deleted day is never added back. Real dates only: the website shows "valid till <today>".
// Included by moves.php and kpm-admin.php; blocked from the web by .htaccess.
if (!function_exists('kpm_seed_offers')) {
function kpm_daily_offer($day) {
  $w = (int)date('N', strtotime($day)); // 1 = Monday
  $by = [
    1 => [10, "Today's offer: Kerala to Bangalore", 'Kerala → Bangalore'],
    2 => [12, "Today's offer: Kerala to Chennai", 'Kerala → Chennai'],
    3 => [15, "Today's offer: return trucks coming home to Kerala", 'Bangalore, Chennai, Mumbai, Hyderabad, Delhi → Kerala'],
    4 => [10, "Today's offer: Kerala to Hyderabad", 'Kerala → Hyderabad'],
    5 => [12, "Today's offer: Kerala to Mumbai and Pune", 'Kerala → Mumbai, Pune'],
    6 => [10, "Today's offer: Kerala to Delhi NCR", 'Kerala → Delhi'],
    7 => [12, "Sunday offer: book today, pickup any day", ''],
  ][$w];
  return ['id' => 'd-' . $day, 'pct' => $by[0], 'title' => $by[1], 'route' => $by[2], 'start' => $day, 'end' => $day];
}
function kpm_seed_offers($dir) {
  if (!is_dir($dir)) return;
  $today = date('Y-m-d');
  $seededF = "$dir/offers-seeded.json"; $offersF = "$dir/offers.json";
  $seeded = is_file($seededF) ? (json_decode((string)file_get_contents($seededF), true) ?: []) : [];
  $o = kpm_daily_offer($today);
  if (!empty($seeded[$o['id']])) return;
  $offers = is_file($offersF) ? (json_decode((string)file_get_contents($offersF), true) ?: []) : [];
  // Tidy: drop Claude's own daily offers that ended more than 7 days ago (mark's own offers are never touched)
  $old = date('Y-m-d', strtotime('-7 days'));
  $offers = array_values(array_filter($offers, function ($x) use ($old) { return empty($x['by']) || ($x['end'] ?? '') >= $old; }));
  $o['added'] = date('c'); $o['by'] = 'Claude (daily)';
  array_unshift($offers, $o); $seeded[$o['id']] = date('c'); $seeded = array_slice($seeded, -60, null, true);
  file_put_contents($offersF, json_encode($offers, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX); @chmod($offersF, 0600);
  file_put_contents($seededF, json_encode($seeded)); @chmod($seededF, 0600);
}
}
