<?php
/**
 * EasyWebDAV - Single File WebDAV Server & File Manager
 * Optimized for UI/UX and Performance
 * By Prince 2025.11 | https://github.com/Andeasw/EasyWebDAV-PHP
 *
 * Optimizations & Fixes:
 *  - Stable, customizable share entry filename (global + per-share) instead of random s-xxxxx.php
 *  - Share password can be saved, kept when editing other settings, or explicitly cleared
 *  - Custom share path accepts 1-128 chars (letters, digits, - and _) with validation feedback
 *  - Custom "max uses" value now saved correctly
 *  - Online text file viewer/editor (txt, js, json, css, html, md, code, etc.) with Ctrl+S
 *  - Safer DOM-based form submission and output escaping
 */
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('X-XSS-Protection: 1; mode=block');
define('LOG_ENABLED', true);
define('LOG_PATH', __DIR__.'/logs');
error_reporting(0);
@ini_set('display_errors', '0');
@set_time_limit(0);
@ignore_user_abort(true);
date_default_timezone_set('PRC');

// --- Environment Init ---
if(LOG_ENABLED && !file_exists(LOG_PATH)) @mkdir(LOG_PATH, 0755, true);
if(session_status()===PHP_SESSION_NONE) session_start();
if(empty($_SESSION['t'])) $_SESSION['t']=bin2hex(random_bytes(32));
$csrf=$_SESSION['t'];
// Chunked editor save requests are stateless after CSRF; release the session lock before auth
// so parallel chunks can be handled concurrently by PHP-FPM/Apache workers.
if(($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['act']) && in_array($_POST['act'], ['save_begin','save_chunk','save_finish','save_abort'], true)){
    if(session_status() === PHP_SESSION_ACTIVE) session_write_close();
}

// --- Constants & Pathing ---
define('ROOT', __DIR__);
$__script = basename($_SERVER['SCRIPT_NAME'] ?? '');
if($__script === '' || $__script === '.' || $__script === DIRECTORY_SEPARATOR) $__script = basename(__FILE__);
define('S_NAME', $__script);
define('S_PATH', ROOT.'/storage');
define('AUTH_F', ROOT.'/.htpasswd.php');
define('SHARE_F', ROOT.'/.shares.php');
define('CONFIG_F', ROOT.'/.config.php');
define('DENY', ['.','..','.htaccess','.htpasswd.php','.shares.php','.config.php',S_NAME,basename(__FILE__)]);

$proto = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
if(!empty($_SERVER['HTTP_X_FORWARDED_PROTO'])){
    $fp = strtolower(trim(explode(',', (string)$_SERVER['HTTP_X_FORWARDED_PROTO'])[0]));
    if($fp === 'https' || $fp === 'http') $proto = $fp;
}
$host = $_SERVER['HTTP_HOST'] ?? ($_SERVER['SERVER_NAME'] ?? 'localhost');
$host = preg_replace('/[^A-Za-z0-9.\-:\[\]]/', '', (string)$host);
if($host === '') $host = 'localhost';
$scriptDir = str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/'));
$basePath = ($scriptDir === '/' || $scriptDir === '.' || $scriptDir === '\\') ? '' : rtrim($scriptDir, '/');
define('BASE', $proto.'://'.$host.$basePath);

// --- Helper Functions ---
function client_ip() {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    if (isset($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $ips = explode(',', $_SERVER['HTTP_X_FORWARDED_FOR']);
        $ip = trim($ips[0]);
    }
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}

function log_action($action, $details='', $user='', $st='success'){
    if(!LOG_ENABLED) return;
    $user = $user ?: ($_SERVER['PHP_AUTH_USER'] ?? 'guest');
    $log = sprintf("[%s] [%s] [%s] [%s] [%s] %s\n", date('Y-m-d H:i:s'), $user, client_ip(), strtoupper($st), $action, $details);
    @file_put_contents(LOG_PATH.'/'.date('Y-m-d').'.log', $log, FILE_APPEND | LOCK_EX);
}

function jsq($v){
    $flags = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | (defined('JSON_INVALID_UTF8_SUBSTITUTE') ? JSON_INVALID_UTF8_SUBSTITUTE : 0);
    return htmlspecialchars(json_encode($v, $flags), ENT_QUOTES, 'UTF-8');
}

// --- Config / Shares / Entry Helpers ---
$CFG = null;
function cfg(){
    global $CFG;
    if($CFG === null){
        $CFG = [];
        if(is_file(CONFIG_F)){
            $c = @include CONFIG_F;
            if(is_array($c)) $CFG = $c;
        }
    }
    return $CFG;
}
function cfg_save($c){
    global $CFG;
    $CFG = $c;
    @file_put_contents(CONFIG_F, "<?php\nreturn ".var_export($c, true).";\n", LOCK_EX);
    @chmod(CONFIG_F, 0600);
}
function edit_max_bytes(){
    $c = cfg();
    $v = intval($c['edit_max'] ?? 0);
    if($v <= 0) $v = 2 * 1024 * 1024;
    return max(1024 * 1024, min(50 * 1024 * 1024, $v));
}
function ini_size_bytes($val){
    $val = trim((string)$val);
    if($val === '') return 0;
    $last = strtolower($val[strlen($val) - 1]);
    $num = floatval($val);
    if($last === 'g') $num *= 1024 * 1024 * 1024;
    elseif($last === 'm') $num *= 1024 * 1024;
    elseif($last === 'k') $num *= 1024;
    return intval($num);
}
function editor_chunk_bytes(){
    $limit = ini_size_bytes(ini_get('post_max_size'));
    if($limit <= 0) $limit = 8 * 1024 * 1024;
    $suh = ini_get('suhosin.post.max_value_length');
    if($suh !== false && intval($suh) > 0) $limit = min($limit, intval($suh));
    // Base64 transport expands by ~33%; keep each request well below the limit
    $chunk = intval($limit / 4);
    return max(4 * 1024, min(32 * 1024, $chunk));
}
function editor_backup_enabled(){
    $c = cfg();
    return !array_key_exists('editor_backup', $c) ? true : !empty($c['editor_backup']);
}
function default_sort_key(){
    $c = cfg();
    $s = (string)($c['default_sort'] ?? 'name_asc');
    $allowed = ['name_asc','name_desc','time_desc','time_asc','size_desc','size_asc'];
    return in_array($s, $allowed, true) ? $s : 'name_asc';
}
function normalize_encoding($e){
    $e = strtoupper(trim((string)$e));
    $e = str_replace('_', '-', $e);
    if($e === 'UTF8' || $e === 'UTF-8') return 'UTF-8';
    if($e === 'GBK' || $e === 'GB2312' || $e === 'GB18030' || $e === 'CP936') return 'GBK';
    return '';
}
function detect_encoding($data){
    if($data === '') return 'UTF-8';
    if(strncmp($data, "\xEF\xBB\xBF", 3) === 0) return 'UTF-8';
    if(preg_match('//u', $data)) return 'UTF-8';
    if(function_exists('mb_detect_encoding')){
        $enc = @mb_detect_encoding($data, ['GB18030', 'GBK', 'BIG5', 'UTF-8'], true);
        if($enc){
            $enc = strtoupper((string)$enc);
            if(strpos($enc, 'GB') === 0 || $enc === 'CP936') return 'GBK';
            if($enc === 'UTF-8') return 'UTF-8';
        }
    }
    return 'GBK';
}
function convert_to_utf8($data, $enc){
    if($enc === 'UTF-8') return $data;
    $from = ($enc === 'GBK') ? 'GB18030' : $enc;
    if(function_exists('mb_convert_encoding')){
        $r = @mb_convert_encoding($data, 'UTF-8', $from);
        if($r !== false) return $r;
    }
    if(function_exists('iconv')){
        $r = @iconv($from, 'UTF-8//IGNORE', $data);
        if($r !== false) return $r;
    }
    return false;
}
function convert_from_utf8($data, $enc){
    if($enc === 'UTF-8') return $data;
    $to = ($enc === 'GBK') ? 'GB18030' : $enc;
    if(function_exists('mb_convert_encoding')){
        $r = @mb_convert_encoding($data, $to, 'UTF-8');
        if($r !== false) return $r;
    }
    if(function_exists('iconv')){
        $r = @iconv('UTF-8', $to.'//IGNORE', $data);
        if($r !== false) return $r;
    }
    return false;
}
function format_bytes($b){
    $u = ['B', 'KB', 'MB', 'GB'];
    $i = 0; $b = floatval($b);
    while($b >= 1024 && $i < 3){ $b /= 1024; $i++; }
    return round($b, 2) . ' ' . $u[$i];
}
function backup_max_count(){
    $c = cfg();
    $v = intval($c['backup_max'] ?? 0);
    if($v <= 0) $v = 3;
    return max(1, min(50, $v));
}
function backup_retention_days(){
    $c = cfg();
    $v = intval($c['backup_retention_days'] ?? 0);
    if($v <= 0) $v = 7;
    return max(1, min(365, $v));
}
function backup_recycle_days(){
    $c = cfg();
    $v = intval($c['backup_recycle_days'] ?? 0);
    if($v <= 0) $v = 7;
    return max(1, min(365, $v));
}
function backup_keep_latest(){
    $c = cfg();
    return !array_key_exists('backup_keep_latest', $c) ? true : !empty($c['backup_keep_latest']);
}
function backup_dir(){
    $dir = ROOT . '/.backups';
    if(!is_dir($dir)){
        @mkdir($dir, 0755, true);
        if(!file_exists($dir . '/.htaccess')) @file_put_contents($dir . '/.htaccess', "Deny from all");
    }
    return is_dir($dir) ? $dir : '';
}
function backup_meta_file($dir, $bn){
    return $dir . '/' . preg_replace('/\.bak$/i', '', $bn) . '.meta';
}
function backup_read_meta($bn){
    $dir = backup_dir();
    if($dir === '') return null;
    $mf = backup_meta_file($dir, $bn);
    if(!is_file($mf)) return null;
    $m = json_decode((string)@file_get_contents($mf), true);
    return is_array($m) ? $m : null;
}
function backup_write_meta($bn, $meta){
    $dir = backup_dir();
    if($dir === '') return false;
    return @file_put_contents(backup_meta_file($dir, $bn), json_encode($meta), LOCK_EX) !== false;
}
function backup_delete_files($bn){
    $dir = backup_dir();
    if($dir === '') return;
    if(!preg_match('/^[a-f0-9]{16}\.[A-Za-z0-9_\-]+\.bak$/', $bn)) return;
    @unlink($dir . '/' . $bn);
    @unlink(backup_meta_file($dir, $bn));
}
function backup_safe_rel($rel){
    $rel = str_replace('\\', '/', trim((string)$rel, '/'));
    if($rel === '') return false;
    $parts = explode('/', $rel);
    $clean = [];
    foreach($parts as $p){
        if($p === '' || $p === '.' || $p === '..') return false;
        if(in_array($p, DENY, true) || preg_match('/[\/\\\\:\*\?"<>\|\x00-\x1F]/', $p)) return false;
        $clean[] = $p;
    }
    return implode('/', $clean);
}
function backup_group_key($path, $bn){
    if($path !== '') return 'p:' . $path;
    $pos = strpos($bn, '.');
    return 'h:' . ($pos === false ? $bn : substr($bn, 0, $pos));
}
function backup_scan(){
    $dir = backup_dir();
    if($dir === '') return [];
    $files = glob($dir . '/*.bak');
    if(!is_array($files)) return [];
    $items = [];
    foreach($files as $f){
        $bn = basename($f);
        if(!preg_match('/^[a-f0-9]{16}\.[A-Za-z0-9_\-]+\.bak$/', $bn)) continue;
        $meta = backup_read_meta($bn);
        $path = ($meta && isset($meta['path'])) ? (string)$meta['path'] : '';
        $time = ($meta && !empty($meta['time'])) ? floatval($meta['time']) : intval(@filemtime($f));
        $del = $meta ? intval($meta['deleted_at'] ?? 0) : 0;
        $items[] = [
            'id' => $bn,
            'file' => $f,
            'prefix' => substr($bn, 0, 16),
            'path' => $path,
            'time' => $time,
            'deleted_at' => $del,
            'size' => intval(@filesize($f)),
            'has_meta' => is_array($meta),
        ];
    }
    return $items;
}
function backup_gc(){
    $dir = backup_dir();
    if($dir === '') return;
    @file_put_contents($dir . '/.gc', time(), LOCK_EX);
    $now = time();
    $max = backup_max_count();
    $retSec = backup_retention_days() * 86400;
    $recSec = backup_recycle_days() * 86400;
    $keepLatest = backup_keep_latest();
    $groups = [];
    foreach(backup_scan() as $it){
        if($it['deleted_at'] > 0){
            if($now - $it['deleted_at'] > $recSec) backup_delete_files($it['id']);
            continue;
        }
        $key = backup_group_key($it['path'], $it['id']);
        $groups[$key][] = $it;
    }
    foreach($groups as $group){
        usort($group, function($a, $b){
            if($a['time'] !== $b['time']) return $b['time'] <=> $a['time'];
            return strcmp($b['id'], $a['id']);
        });
        foreach($group as $idx => $it){
            $isLatest = ($idx === 0);
            $tooMany = ($idx >= $max);
            $expired = ($retSec > 0 && ($now - $it['time']) > $retSec);
            if($tooMany || ($expired && !($isLatest && $keepLatest))){
                backup_delete_files($it['id']);
            }
        }
    }
}
function backup_gc_if_due(){
    $dir = backup_dir();
    if($dir === '') return;
    $gc = $dir . '/.gc';
    $last = is_file($gc) ? intval(@file_get_contents($gc)) : 0;
    if($last <= 0 || time() - $last > 3600) backup_gc();
}
function backup_editor_file($target, $rel){
    $dir = backup_dir();
    if($dir === '') return '';
    $safeRel = backup_safe_rel($rel);
    if($safeRel === false) $safeRel = '';
    // Reactivate backups of this path if the file exists again
    if($safeRel !== ''){
        foreach(glob($dir . '/*.meta') ?: [] as $mf){
            $m = json_decode((string)@file_get_contents($mf), true);
            if(is_array($m) && ($m['path'] ?? '') === $safeRel && !empty($m['deleted_at'])){
                $m['deleted_at'] = 0;
                @file_put_contents($mf, json_encode($m), LOCK_EX);
            }
        }
    }
    $prefix = substr(sha1((string)$safeRel), 0, 16);
    $stamp = date('Ymd-His');
    $bn = $prefix . '.' . $stamp . '.bak';
    if(file_exists($dir . '/' . $bn)) $bn = $prefix . '.' . $stamp . '_' . substr(bin2hex(random_bytes(2)), 0, 4) . '.bak';
    if(!@copy($target, $dir . '/' . $bn)) return '';
    backup_write_meta($bn, ['path' => $safeRel, 'time' => microtime(true), 'size' => intval(@filesize($target)), 'deleted_at' => 0]);
    backup_gc();
    return $bn;
}
function backup_mark_deleted($rel){
    $dir = backup_dir();
    if($dir === '') return 0;
    $rel = str_replace('\\', '/', trim((string)$rel, '/'));
    if($rel === '') return 0;
    $now = time();
    $cnt = 0;
    foreach(glob($dir . '/*.meta') ?: [] as $mf){
        $m = json_decode((string)@file_get_contents($mf), true);
        if(!is_array($m)) continue;
        $p = (string)($m['path'] ?? '');
        if($p === '') continue;
        if($p === $rel || strpos($p, $rel . '/') === 0){
            if(empty($m['deleted_at'])){
                $m['deleted_at'] = $now;
                @file_put_contents($mf, json_encode($m), LOCK_EX);
                $cnt++;
            }
        }
    }
    return $cnt;
}
function backup_update_paths($oldRel, $newRel){
    $dir = backup_dir();
    if($dir === '') return;
    $oldRel = str_replace('\\', '/', trim((string)$oldRel, '/'));
    $newRel = str_replace('\\', '/', trim((string)$newRel, '/'));
    if($oldRel === '' || $newRel === '' || $oldRel === $newRel) return;
    foreach(glob($dir . '/*.meta') ?: [] as $mf){
        $m = json_decode((string)@file_get_contents($mf), true);
        if(!is_array($m)) continue;
        $p = (string)($m['path'] ?? '');
        if($p === '') continue;
        $np = null;
        if($p === $oldRel) $np = $newRel;
        elseif(strpos($p, $oldRel . '/') === 0) $np = $newRel . substr($p, strlen($oldRel));
        if($np !== null && $np !== $p){
            $m['path'] = $np;
            $m['deleted_at'] = 0;
            @file_put_contents($mf, json_encode($m), LOCK_EX);
        }
    }
}
function backup_activate_path($rel){
    $dir = backup_dir();
    if($dir === '') return;
    $rel = (string)$rel;
    foreach(glob($dir . '/*.meta') ?: [] as $mf){
        $m = json_decode((string)@file_get_contents($mf), true);
        if(is_array($m) && ($m['path'] ?? '') === $rel && !empty($m['deleted_at'])){
            $m['deleted_at'] = 0;
            @file_put_contents($mf, json_encode($m), LOCK_EX);
        }
    }
}
function backup_restore($id){
    $dir = backup_dir();
    if($dir === '') return ['ok' => false, 'error' => 'Backup dir unavailable'];
    if(!preg_match('/^[a-f0-9]{16}\.[A-Za-z0-9_\-]+\.bak$/', $id)) return ['ok' => false, 'error' => 'Invalid backup id'];
    $src = $dir . '/' . $id;
    if(!is_file($src)) return ['ok' => false, 'error' => 'Backup not found'];
    $meta = backup_read_meta($id);
    if(!$meta || empty($meta['path'])) return ['ok' => false, 'error' => 'Backup has no path metadata'];
    $rel = backup_safe_rel((string)$meta['path']);
    if($rel === false) return ['ok' => false, 'error' => 'Invalid backup path'];
    $target = S_PATH . '/' . $rel;
    $parent = dirname($target);
    if(!is_dir($parent) && !@mkdir($parent, 0755, true)) return ['ok' => false, 'error' => 'Cannot create directory'];
    if(is_file($target)){
        $tmp = $dir . '/.' . $id . '.' . bin2hex(random_bytes(3)) . '.tmp';
        if(!@copy($src, $tmp)) return ['ok' => false, 'error' => 'Temp copy failed'];
        if(editor_backup_enabled()) backup_editor_file($target, $rel);
        $ok = @rename($tmp, $target);
        if(!$ok){
            $data = @file_get_contents($tmp);
            $ok = ($data !== false && @file_put_contents($target, $data, LOCK_EX) !== false);
        }
        @unlink($tmp);
        if(!$ok) return ['ok' => false, 'error' => 'Write failed'];
        @chmod($target, 0644);
    } else {
        if(!@copy($src, $target)) return ['ok' => false, 'error' => 'Restore failed'];
        @chmod($target, 0644);
    }
    @touch($target);
    backup_activate_path($rel);
    backup_gc();
    log_action('BACKUP_RESTORE', 'File: ' . $rel . ' From: ' . $id);
    return ['ok' => true, 'path' => $rel];
}
function backup_handle_request(){
    global $csrf, $u;
    $action = (string)($_POST['backup_action'] ?? ($_GET['backup_action'] ?? ''));
    if($action === 'list'){
        backup_gc();
        $filter = isset($_GET['file']) ? str_replace('\\', '/', trim((string)$_GET['file'], '/')) : '';
        $now = time();
        $retSec = backup_retention_days() * 86400;
        $recSec = backup_recycle_days() * 86400;
        $keepLatest = backup_keep_latest();
        $items = backup_scan();
        usort($items, function($a, $b){
            if($a['time'] !== $b['time']) return $b['time'] <=> $a['time'];
            return strcmp($b['id'], $a['id']);
        });
        $latestByGroup = [];
        foreach($items as $it){
            if($it['deleted_at'] > 0) continue;
            $k = backup_group_key($it['path'], $it['id']);
            if(!isset($latestByGroup[$k])) $latestByGroup[$k] = $it['id'];
        }
        $records = [];
        foreach($items as $it){
            if($filter !== '' && $it['path'] !== $filter) continue;
            $k = backup_group_key($it['path'], $it['id']);
            $isLatest = ($it['deleted_at'] === 0 && ($latestByGroup[$k] ?? '') === $it['id']);
            $expiresAt = 0;
            if($it['deleted_at'] > 0) $expiresAt = $it['deleted_at'] + $recSec;
            elseif(!($isLatest && $keepLatest)) $expiresAt = $it['time'] + $retSec;
            $records[] = [
                'id' => $it['id'],
                'path' => $it['path'],
                'prefix' => $it['prefix'],
                'time' => $it['time'],
                'time_str' => date('Y-m-d H:i:s', intval($it['time'])),
                'size' => $it['size'],
                'size_h' => format_bytes($it['size']),
                'deleted_at' => $it['deleted_at'],
                'deleted_str' => $it['deleted_at'] > 0 ? date('Y-m-d H:i:s', intval($it['deleted_at'])) : '',
                'expires_at' => $expiresAt,
                'expires_str' => $expiresAt > 0 ? date('Y-m-d H:i:s', intval($expiresAt)) : '',
                'days_left' => $it['deleted_at'] > 0 ? max(0, intval(ceil(($expiresAt - $now) / 86400))) : 0,
                'latest' => $isLatest,
                'can_restore' => $it['path'] !== '' && backup_safe_rel($it['path']) !== false,
            ];
        }
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode([
            'ok' => true,
            'records' => $records,
            'retention_days' => backup_retention_days(),
            'recycle_days' => backup_recycle_days(),
            'max_backups' => backup_max_count(),
            'keep_latest' => $keepLatest,
        ], JSON_UNESCAPED_UNICODE);
        exit;
    }
    if($_SERVER['REQUEST_METHOD'] !== 'POST' || empty($_POST['t']) || !hash_equals((string)$csrf, (string)$_POST['t'])){
        http_response_code(403);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => false, 'error' => 'CSRF token mismatch']);
        exit;
    }
    if($action === 'restore'){
        $id = basename((string)($_POST['id'] ?? ''));
        $res = backup_restore($id);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode($res, JSON_UNESCAPED_UNICODE);
        exit;
    }
    if($action === 'delete'){
        $id = basename((string)($_POST['id'] ?? ''));
        $dir = backup_dir();
        if($dir === '' || !preg_match('/^[a-f0-9]{16}\.[A-Za-z0-9_\-]+\.bak$/', $id) || !is_file($dir . '/' . $id)){
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['ok' => false, 'error' => 'Backup not found']);
            exit;
        }
        backup_delete_files($id);
        log_action('BACKUP_DELETE', 'Backup: ' . $id, $u);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => true]);
        exit;
    }
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'error' => 'Unknown action']);
    exit;
}
function edit_tmp_dir(){
    $dir = ROOT . '/.edit_tmp';
    if(!is_dir($dir)){
        @mkdir($dir, 0755, true);
        if(!file_exists($dir . '/.htaccess')) @file_put_contents($dir . '/.htaccess', "Deny from all");
    }
    return is_dir($dir) ? $dir : '';
}
function edit_cleanup_stale(){
    $dir = edit_tmp_dir();
    if($dir === '') return;
    $files = glob($dir . '/*');
    if(!is_array($files)) return;
    $now = time();
    foreach($files as $f){
        if(basename($f) === '.htaccess') continue;
        if(@filemtime($f) < $now - 3600) @unlink($f);
    }
}
function edit_upload_id_valid($id){
    return is_string($id) && preg_match('/^[a-f0-9]{32}$/', $id) === 1;
}
function normalize_entry($name){
    $name = ltrim(trim((string)$name), '/');
    if($name === '') return '';
    $name = preg_replace('/\.php$/i', '', $name) . '.php';
    return $name;
}
function valid_entry_name($name){
    $name = normalize_entry($name);
    if($name === '') return false;
    if(!preg_match('/^[A-Za-z0-9][A-Za-z0-9_-]{0,58}\.php$/', $name)) return false;
    if(strcasecmp($name, S_NAME) === 0 || strcasecmp($name, basename(__FILE__)) === 0) return false;
    if(file_exists(ROOT.'/'.$name)) return false;
    return $name;
}
function default_share_entry(){
    $c = cfg();
    $e = isset($c['share_entry']) ? (string)$c['share_entry'] : '';
    if($e !== '' && preg_match('/^[A-Za-z0-9][A-Za-z0-9_-]{0,58}\.php$/', $e) && !file_exists(ROOT.'/'.$e) && strcasecmp($e, S_NAME) !== 0){
        return $e;
    }
    do {
        $e = 's-' . substr(bin2hex(random_bytes(3)), 0, 5) . '.php';
    } while(file_exists(ROOT.'/'.$e) || strcasecmp($e, S_NAME) === 0);
    $c['share_entry'] = $e;
    cfg_save($c);
    return $e;
}
function valid_share_token($t){
    return is_string($t) && preg_match('/^[A-Za-z0-9_-]{1,128}$/', $t) === 1;
}
function shares_load(){
    if(!is_file(SHARE_F)) return [];
    $s = @include SHARE_F;
    return is_array($s) ? $s : [];
}
function shares_save($s){
    @file_put_contents(SHARE_F, "<?php\nreturn ".var_export($s, true).";\n", LOCK_EX);
    @chmod(SHARE_F, 0600);
}
function share_link($token, $entry = ''){
    if($entry === '') $entry = default_share_entry();
    return BASE . '/' . rawurlencode($entry) . '/s/' . rawurlencode($token);
}
function all_share_entries(){
    $entries = [default_share_entry()];
    foreach(shares_load() as $shr){
        if(is_array($shr) && !empty($shr['entry']) && preg_match('/^[A-Za-z0-9][A-Za-z0-9_-]{0,58}\.php$/', (string)$shr['entry'])){
            $entries[] = (string)$shr['entry'];
        }
    }
    return array_values(array_unique($entries));
}
function write_htaccess(){
    $ht  = "Options -Indexes\n";
    $di = S_NAME;
    if(strcasecmp(S_NAME, 'index.php') !== 0) $di .= ' index.php';
    $ht .= "DirectoryIndex " . $di . "\n";
    $ht .= "RewriteEngine On\n";
    $ht .= "RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\n";
    $ht .= "RewriteRule ^(\\.htpasswd\\.php|\\.shares\\.php|\\.config\\.php|\\.backups/|\\.edit_tmp/|logs/) - [F,L]\n";
    if(!preg_match('/^s-[a-zA-Z0-9_-]+\.php$/i', S_NAME)){
        $ht .= "RewriteRule ^s-[a-zA-Z0-9_-]+\\.php(.*)$ " . S_NAME . "$1 [L,QSA]\n";
    }
    foreach(all_share_entries() as $e){
        if(preg_match('/^s-[a-zA-Z0-9_-]+\.php$/i', $e)) continue;
        $ht .= "RewriteRule ^" . preg_quote($e, '/') . "(.*)$ " . S_NAME . "$1 [L,QSA]\n";
    }
    // Front-controller fallback so WebDAV clients can use the directory base URL
    // (e.g. https://host/ or https://host/dav/) without a virtual "index.php" folder.
    $scriptUri = '/' . ltrim(str_replace('\\', '/', (string)($_SERVER['SCRIPT_NAME'] ?? ('/' . S_NAME))), '/');
    if($scriptUri === '/' || $scriptUri === '/.') $scriptUri = '/' . S_NAME;
    $exclude = preg_quote($scriptUri, '#');
    $ht .= "RewriteCond %{REQUEST_FILENAME} !-f\n";
    $ht .= "RewriteCond %{REQUEST_FILENAME} !-d\n";
    $ht .= "RewriteCond %{REQUEST_URI} !^" . $exclude . "(/|$)\n";
    $ht .= "RewriteRule ^(.*)$ " . S_NAME . " [L,QSA]";
    $htPath = ROOT . '/.htaccess';
    if(!file_exists($htPath) || @file_get_contents($htPath) !== $ht){
        @file_put_contents($htPath, $ht);
    }
}

// --- MIME / Text / Streaming Helpers ---
function mime_type($f){
    static $m = [
        'txt'=>'text/plain','text'=>'text/plain','log'=>'text/plain','md'=>'text/markdown','markdown'=>'text/markdown',
        'html'=>'text/html','htm'=>'text/html','xhtml'=>'application/xhtml+xml','css'=>'text/css',
        'js'=>'application/javascript','mjs'=>'application/javascript','cjs'=>'application/javascript',
        'json'=>'application/json','jsonc'=>'application/json','xml'=>'application/xml','svg'=>'image/svg+xml',
        'jpg'=>'image/jpeg','jpeg'=>'image/jpeg','png'=>'image/png','gif'=>'image/gif','webp'=>'image/webp','bmp'=>'image/bmp','ico'=>'image/x-icon',
        'mp4'=>'video/mp4','webm'=>'video/webm','mov'=>'video/quicktime','mp3'=>'audio/mpeg','wav'=>'audio/wav','ogg'=>'audio/ogg','flac'=>'audio/flac',
        'pdf'=>'application/pdf','zip'=>'application/zip','rar'=>'application/vnd.rar','7z'=>'application/x-7z-compressed','tar'=>'application/x-tar','gz'=>'application/gzip',
        'doc'=>'application/msword','docx'=>'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        'xls'=>'application/vnd.ms-excel','xlsx'=>'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        'ppt'=>'application/vnd.ms-powerpoint','pptx'=>'application/vnd.openxmlformats-officedocument.presentationml.presentation',
        'csv'=>'text/csv','tsv'=>'text/tab-separated-values','ini'=>'text/plain','conf'=>'text/plain','cfg'=>'text/plain',
        'yml'=>'text/plain','yaml'=>'text/plain','toml'=>'text/plain','sql'=>'text/plain','sh'=>'text/plain','bat'=>'text/plain',
        'py'=>'text/plain','rb'=>'text/plain','java'=>'text/plain','c'=>'text/plain','h'=>'text/plain','cpp'=>'text/plain','php'=>'text/plain',
    ];
    $x = strtolower(pathinfo((string)$f, PATHINFO_EXTENSION));
    return $m[$x] ?? 'application/octet-stream';
}
function is_text_file($name){
    static $exts = ['txt','text','log','md','markdown','js','mjs','cjs','jsx','ts','tsx','json','jsonc','html','htm','xhtml','css','scss','sass','less','xml','svg','yml','yaml','ini','conf','cfg','env','csv','tsv','php','phtml','py','rb','java','kt','c','h','cpp','hpp','cc','cs','go','rs','sh','bash','zsh','bat','cmd','ps1','sql','vue','svelte','toml','lock','properties','htaccess','gitignore','editorconfig'];
    $base = strtolower(basename((string)$name));
    if(in_array($base, ['license','readme','makefile','dockerfile','.htaccess','.env','.gitignore','.editorconfig'], true)) return true;
    $x = strtolower(pathinfo($base, PATHINFO_EXTENSION));
    return $x !== '' && in_array($x, $exts, true);
}
function content_disposition($type, $name){
    $fallback = preg_replace('/[^\x20-\x7E]/', '_', (string)$name);
    $fallback = str_replace(['"', '\\'], ['_', '_'], (string)$fallback);
    return $type . '; filename="' . $fallback . '"; filename*=UTF-8\'\'' . rawurlencode((string)$name);
}
function parse_range($size){
    if(empty($_SERVER['HTTP_RANGE'])) return null;
    $h = trim((string)$_SERVER['HTTP_RANGE']);
    if(!preg_match('/^bytes=(\d*)-(\d*)$/', $h, $m)) return null;
    if($m[1] === '' && $m[2] === '') return false;
    if($m[1] === ''){
        $suffix = intval($m[2]);
        if($suffix <= 0) return false;
        $start = max(0, $size - $suffix);
        $end = $size - 1;
    } else {
        $start = intval($m[1]);
        $end = ($m[2] === '') ? $size - 1 : intval($m[2]);
        if($end >= $size) $end = $size - 1;
    }
    if($size <= 0 || $start < 0 || $start >= $size || $start > $end || $end < 0) return false;
    return [$start, $end];
}
function stream_file($file, $opts = []){
    $size = @filesize($file);
    if($size === false){ http_response_code(404); exit; }
    $mime = mime_type($file);
    $name = basename($file);
    $download = !empty($opts['download']);
    $escape = !empty($opts['escape']);
    $isText = (strpos($mime, 'text/') === 0);

    if($escape){
        $out = htmlspecialchars((string)file_get_contents($file), ENT_QUOTES, 'UTF-8');
        header('Content-Type: ' . $mime . ($isText ? '; charset=utf-8' : ''));
        header('Content-Security-Policy: default-src \'none\'');
        header('Content-Disposition: ' . content_disposition('inline', $name));
        header('Content-Length: ' . strlen($out));
        if(!empty($opts['etag'])) header('ETag: "' . md5($out) . '"');
        if(($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'HEAD') echo $out;
        exit;
    }

    header('Content-Type: ' . $mime . ($isText ? '; charset=utf-8' : ''));
    header('Accept-Ranges: bytes');
    header('Content-Disposition: ' . content_disposition($download ? 'attachment' : 'inline', $name));
    if(!empty($opts['etag'])) header('ETag: "' . md5_file($file) . '"');

    $range = parse_range($size);
    if($range === false){
        http_response_code(416);
        header('Content-Range: bytes */' . $size);
        exit;
    }
    if($range !== null){
        list($start, $end) = $range;
        http_response_code(206);
        header('Content-Range: bytes ' . $start . '-' . $end . '/' . $size);
    } else {
        $start = 0;
        $end = $size - 1;
    }
    $length = ($size > 0) ? ($end - $start + 1) : 0;
    header('Content-Length: ' . $length);
    if(($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'HEAD') exit;
    if($length <= 0) exit;
    $fp = @fopen($file, 'rb');
    if(!$fp) exit;
    fseek($fp, $start);
    $remaining = $length;
    while($remaining > 0 && !feof($fp)){
        $chunk = fread($fp, (int)min(65536, $remaining));
        if($chunk === false || $chunk === '') break;
        echo $chunk;
        $remaining -= strlen($chunk);
        @flush();
    }
    fclose($fp);
    exit;
}

// --- Storage & .htaccess Init ---
if(!file_exists(S_PATH)) @mkdir(S_PATH, 0755, true);
if(!file_exists(S_PATH.'/.htaccess')) @file_put_contents(S_PATH.'/.htaccess', "Deny from all");
write_htaccess();

// --- Share Link Logic (Run before Auth) ---
function render_share_password($fname, $err_msg){
    ?>
    <!DOCTYPE html>
    <html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Protected Share</title>
    <style>
    body{font-family:system-ui,-apple-system,sans-serif;background:#f5f7fa;display:flex;justify-content:center;align-items:center;height:100vh;margin:0;color:#333}
    .box{background:#fff;padding:40px;border-radius:16px;box-shadow:0 10px 25px rgba(0,0,0,0.05);width:100%;max-width:320px;text-align:center}
    input{width:100%;padding:12px;margin:20px 0;border:2px solid #e0e0e0;border-radius:8px;box-sizing:border-box;font-size:16px}
    input:focus{outline:none;border-color:#5c6bc0}
    button{background:#5c6bc0;color:#fff;border:none;padding:12px 24px;border-radius:8px;font-size:16px;cursor:pointer;width:100%}
    button:hover{background:#3949ab}
    .err{color:#e53935;font-size:14px;margin-bottom:10px;display:block}
    h3{margin-top:0;color:#1a237e}
    </style></head>
    <body><div class="box">
        <h3>Protected File</h3>
        <p style="color:#78909c;font-size:14px;margin-bottom:0"><?=htmlspecialchars($fname, ENT_QUOTES, 'UTF-8')?></p>
        <form method="post" autocomplete="off">
            <input type="password" name="sp" placeholder="Enter Password" autofocus required>
            <?php if($err_msg): ?><span class="err"><?=htmlspecialchars($err_msg, ENT_QUOTES, 'UTF-8')?></span><?php endif; ?>
            <button>Unlock</button>
        </form>
    </div></body></html>
    <?php
}

function serve_share($token, $shares, $share){
    $path = S_PATH . '/' . ltrim((string)($share['path'] ?? ''), '/');
    $real = realpath($path);
    $store = realpath(S_PATH);
    if($real === false || $store === false || strpos($real, $store . DIRECTORY_SEPARATOR) !== 0 || !is_file($real)){
        http_response_code(404);
        die('Invalid link or file not found');
    }
    $f = $real;

    // 1. Password Check (session remembers unlock for this password hash)
    if(!empty($share['pwd'])){
        $key = md5((string)$share['pwd']);
        $pass_ok = isset($_SESSION['share_unlocked'][$token]) && is_string($_SESSION['share_unlocked'][$token]) && hash_equals($key, $_SESSION['share_unlocked'][$token]);
        $err_msg = '';
        if(!$pass_ok && isset($_POST['sp'])){
            if(password_verify((string)$_POST['sp'], (string)$share['pwd'])){
                $pass_ok = true;
                $_SESSION['share_unlocked'][$token] = $key;
            } else {
                $err_msg = 'Invalid Password';
            }
        }
        if(!$pass_ok){
            render_share_password(basename($f), $err_msg);
            exit;
        }
    }

    // 2. Logic Checks
    $now = time();
    if(!empty($share['start_ts']) && intval($share['start_ts']) > $now){
        http_response_code(403);
        die('Link not active yet. Starts at: ' . date('Y-m-d H:i:s', intval($share['start_ts'])));
    }
    $expires = intval($share['expires'] ?? 0);
    if($expires > 0 && $now > $expires){
        http_response_code(410);
        die('Link expired (Time)');
    }
    $maxUses = intval($share['max_uses'] ?? 0);
    $uses = intval($share['uses'] ?? 0);
    if($maxUses > 0 && $uses >= $maxUses){
        http_response_code(410);
        die('Link expired (Max uses)');
    }

    // 3. Update Stats
    $nowTs = time();
    $ip = client_ip();
    $shares[$token]['uses'] = $uses + 1;
    $shares[$token]['last_access'] = $nowTs;
    $shares[$token]['last_ip'] = $ip;
    if(empty($_SERVER['HTTP_RANGE'])){
        $log = (isset($share['access_log']) && is_array($share['access_log'])) ? $share['access_log'] : [];
        $log[] = ['t' => $nowTs, 'ip' => $ip];
        if(count($log) > 20) $log = array_slice($log, -20);
        $shares[$token]['access_log'] = array_values($log);
    }
    shares_save($shares);
    log_action('SHARE_ACCESS', 'Token: ' . $token . ' IP: ' . $ip . ' Path: ' . ($share['path'] ?? ''));

    // 4. Serve File
    stream_file($f, ['download' => true]);
    exit;
}

$reqPathRaw = explode('?', (string)($_SERVER['REQUEST_URI'] ?? '/'))[0];
$shareToken = '';
$shareByPath = false;
if(preg_match('#/s/([A-Za-z0-9_-]+)(?:/|$)#', $reqPathRaw, $m)){
    $shareToken = $m[1];
    $shareByPath = true;
} elseif(isset($_GET['s']) && is_string($_GET['s'])){
    $shareToken = $_GET['s'];
}
if($shareToken !== '' && valid_share_token($shareToken)){
    $__shares = shares_load();
    if(isset($__shares[$shareToken]) && is_array($__shares[$shareToken])){
        serve_share($shareToken, $__shares, $__shares[$shareToken]);
        exit;
    }
    if(!$shareByPath || !file_exists(S_PATH . '/s/' . $shareToken)){
        http_response_code(404);
        die('Invalid link or file not found');
    }
}

// --- Authentication ---
if(!file_exists(AUTH_F)){
    $au = $_SERVER['PHP_AUTH_USER'] ?? '';
    $ap = $_SERVER['PHP_AUTH_PW'] ?? '';
    if($au !== '' && $ap !== ''){
        @file_put_contents(AUTH_F, "<?php\nreturn ".var_export(['u'=>$au,'h'=>password_hash($ap,PASSWORD_DEFAULT)],true).";\n");
        @chmod(AUTH_F, 0600);
        log_action('INITIAL_SETUP', 'User: '.$au, 'system');
    } else {
        header('WWW-Authenticate: Basic realm="Install"');
        header('HTTP/1.0 401 Unauthorized');
        die('Initial login with admin credentials.');
    }
}
$ac = @include AUTH_F;
if(!is_array($ac)) $ac = [];
$u = $_SERVER['PHP_AUTH_USER'] ?? '';
$p = $_SERVER['PHP_AUTH_PW'] ?? '';
if($u !== ($ac['u'] ?? '') || !password_verify($p, $ac['h'] ?? '')){
    $h = $_SERVER['HTTP_AUTHORIZATION'] ?? ($_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
    if($h && preg_match('/Basic\s+(.*)$/i', $h, $m)){
        $dec = base64_decode($m[1]);
        if($dec !== false && strpos($dec, ':') !== false) list($u, $p) = explode(':', $dec, 2);
    }
    if($u !== ($ac['u'] ?? '') || !password_verify($p, $ac['h'] ?? '')){
        log_action('AUTH_FAILED', 'User: '.$u, $u, 'failed');
        header('WWW-Authenticate: Basic realm="EasyWebDAV"');
        header('HTTP/1.0 401 Unauthorized');
        die('Access Denied');
    }
}
log_action('LOGIN', 'User: '.$u, $u);

// --- UI & Translation ---
$lang = (string)($_COOKIE['l'] ?? 'cn');
if(!in_array($lang, ['cn', 'en', 'de'], true)) $lang = 'cn';
$L = [
    'cn' => [
        'home'=>'首页','back'=>'返回上级','up'=>'上传文件','up_folder'=>'文件夹','new'=>'新建文件夹','cr'=>'创建','nm'=>'名称','sz'=>'大小','tm'=>'修改时间','ac'=>'操作',
        'dl'=>'下载','rn'=>'重命名','cp'=>'复制','mv'=>'移动','rm'=>'删除','sh'=>'分享','emp'=>'空目录','tip'=>'确认执行操作','lnk'=>'直链地址','cpl'=>'复制链接',
        'ok'=>'确定','cc'=>'取消','tar'=>'目标路径','sh_m'=>'分享管理','sh_new'=>'新建分享','sh_up'=>'更新设置','sh_rnd'=>'随机生成','sh_cus'=>'自定义',
        'sh_del'=>'取消分享','sh_ok'=>'链接已复制','exp'=>'有效期','uses'=>'使用情况','unlimited'=>'无限制','days'=>'天','hours'=>'小时','mins'=>'分钟',
        'max_uses'=>'最大次数','set'=>'设置','link_copied'=>'链接已复制','exp_never'=>'永不过期','exp_1d'=>'1天','exp_7d'=>'7天','exp_30d'=>'30天',
        'uses_1'=>'1次','uses_5'=>'5次','uses_10'=>'10次','uses_50'=>'50次','custom'=>'自定义','sharing'=>'分享设置','save'=>'保存','modify'=>'修改配置',
        'log_title'=>'操作日志','log_download'=>'下载日志','log_clear'=>'清空日志','st_exp'=>'已过期','st_ok'=>'分享中','st_wait'=>'未开始','stat'=>'统计信息',
        'exp_at'=>'到期时间','start_at'=>'生效时间','used'=>'已用','delay'=>'生效延时','delay_none'=>'立即生效','delay_10m'=>'10分钟后','delay_1h'=>'1小时后',
        'path_ph'=>'输入路径按回车跳转...','pwd'=>'访问密码','pwd_ph'=>'留空则无密码','sel_all'=>'全选','batch'=>'批量操作','del_sel'=>'删除选中','drag_tip'=>'释放以上传文件',
        'edit'=>'编辑','set_title'=>'系统设置','share_entry'=>'分享入口文件名',
        'share_entry_tip'=>'分享链接中的入口文件（如 share.php），留空则自动生成。修改后新链接立即生效，旧的 s-*.php 入口链接仍然兼容。',
        'share_link_fmt'=>'链接格式：','entry_opt'=>'入口文件（可选）','entry_opt_ph'=>'留空使用全局入口',
        'entry_tip'=>'可单独为该分享指定入口文件名，留空则使用全局入口。',
        'tok_tip'=>'自定义路径仅支持字母、数字、- 和 _，长度 1-128。','tok_ph'=>'字母、数字、-、_，1-128 位',
        'pwd_set'=>'当前已设置密码，留空则保持不变','pwd_set_short'=>'已设置密码，留空保持不变','pwd_none'=>'当前未设置密码','pwd_keep'=>'留空则保持当前密码','pwd_clear'=>'清除密码',
        'saving'=>'保存中...','loading'=>'加载中...','unsaved'=>'有未保存的修改','save_ok'=>'保存成功','save_fail'=>'保存失败','load_fail'=>'加载失败',
        'too_large'=>'文件过大，无法在线编辑',
        'token_invalid'=>'自定义路径无效：仅支持字母、数字、- 和 _，长度 1-128',
        'token_exists'=>'该自定义路径已被其他分享使用',
        'entry_invalid'=>'入口文件名无效或与现有文件冲突（仅支持字母、数字、-、_，以 .php 结尾）',
        'file_not_found'=>'文件不存在','share_not_found'=>'分享不存在或已被删除','settings_saved'=>'设置已保存','editor'=>'在线编辑','chars'=>'字符',
        'show'=>'显示','hide'=>'隐藏','created_at'=>'创建时间','last_access'=>'最近访问','access_log'=>'访问记录','no_access'=>'暂无访问记录',
        'cp_direct'=>'复制直链','qr'=>'二维码','qr_title'=>'分享二维码','download_qr'=>'下载二维码','direct_copied'=>'直链已复制','qr_fail'=>'二维码生成失败',
        'batch_share'=>'批量分享','batch_unshare'=>'批量取消分享','batch_share_done'=>'已创建 {n} 个分享，跳过 {s} 个','batch_unshare_done'=>'已取消 {n} 个分享',
        'checking'=>'检查中...','check_failed'=>'校验失败，请重试',
        'find'=>'查找替换','find_ph'=>'查找内容','repl_ph'=>'替换为','find_next'=>'查找下一个','replace'=>'替换','replace_all'=>'全部替换','case_sensitive'=>'区分大小写',
        'encoding'=>'编码','reload'=>'重新加载','no_matches'=>'未找到匹配','replaced_n'=>'已替换 {n} 处','match_n'=>'共 {n} 处','lines'=>'行','backed_up'=>'已备份',
        'editor_max'=>'在线编辑大小上限（MB）','editor_max_hint'=>'范围 1–50 MB，默认 2 MB','editor_backup'=>'保存前自动备份','editor_backup_hint'=>'在线编辑器保存前自动备份原文件，按下方备份规则清理',
        'default_sort'=>'默认排序','sort_name_asc'=>'名称 A→Z','sort_name_desc'=>'名称 Z→A','sort_time_desc'=>'修改时间 新→旧','sort_time_asc'=>'修改时间 旧→新','sort_size_desc'=>'大小 大→小','sort_size_asc'=>'大小 小→大',
        'backup_max'=>'每文件最多备份数','backup_max_hint'=>'默认 3 份，超出时自动删除最旧',
        'backup_retention'=>'备份有效期（天）','backup_retention_hint'=>'默认 7 天，非最新备份过期自动清理',
        'backup_recycle'=>'删除文件后回收站保留（天）','backup_recycle_hint'=>'默认 7 天，删除文件后其备份保留 7 天再清理',
        'backup_keep_latest'=>'最新备份永久保留','backup_keep_latest_hint'=>'仅最新一份不受有效期限制',
        'backups'=>'备份管理','versions'=>'历史版本','backup_title'=>'备份管理','no_backups'=>'暂无备份','restore'=>'恢复','delete'=>'删除',
        'restore_confirm'=>'确认恢复到该版本？当前文件内容会被覆盖。','delete_backup_confirm'=>'确认删除这个备份？此操作不可恢复。',
        'recycle_bin'=>'回收站','active_backups'=>'文件备份','deleted_at'=>'删除时间','expires_at'=>'有效期至','permanent_badge'=>'永久保留','latest_badge'=>'最新',
        'days_left'=>'剩余 {n} 天','backup_restored'=>'已恢复到所选版本','backup_deleted'=>'备份已删除','legacy_backup'=>'历史备份（无路径信息）',
        'trash_empty'=>'回收站为空','backup_none'=>'该文件暂无备份','backup_rule_summary'=>'最多 {m} 份 · 非最新备份保留 {d} 天 · 最新永久 · 回收站 {r} 天',
    ],
    'en' => [
        'home'=>'Home','back'=>'Back','up'=>'Upload File','up_folder'=>'Folder','new'=>'New Folder','cr'=>'Create','nm'=>'Name','sz'=>'Size','tm'=>'Modified','ac'=>'Actions',
        'dl'=>'Download','rn'=>'Rename','cp'=>'Copy','mv'=>'Move','rm'=>'Delete','sh'=>'Share','emp'=>'Empty','tip'=>'Confirm Action','lnk'=>'Link','cpl'=>'Copy Link',
        'ok'=>'OK','cc'=>'Cancel','tar'=>'Target Path','sh_m'=>'Share Manager','sh_new'=>'New Share','sh_up'=>'Update Settings','sh_rnd'=>'Random','sh_cus'=>'Custom',
        'sh_del'=>'Unshare','sh_ok'=>'Link Copied','exp'=>'Expires In','uses'=>'Usage','unlimited'=>'Unlimited','days'=>'days','hours'=>'hours','mins'=>'minutes',
        'max_uses'=>'Max Uses','set'=>'Settings','link_copied'=>'Link copied','exp_never'=>'Never','exp_1d'=>'1 day','exp_7d'=>'7 days','exp_30d'=>'30 days',
        'uses_1'=>'1 use','uses_5'=>'5 uses','uses_10'=>'10 uses','uses_50'=>'50 uses','custom'=>'Custom','sharing'=>'Sharing Settings','save'=>'Save','modify'=>'Modify Share',
        'log_title'=>'Operation Logs','log_download'=>'Download Log','log_clear'=>'Clear Log','st_exp'=>'EXPIRED','st_ok'=>'SHARED','st_wait'=>'WAITING','stat'=>'Statistics',
        'exp_at'=>'Expires At','start_at'=>'Starts At','used'=>'Used','delay'=>'Start Delay','delay_none'=>'Immediate','delay_10m'=>'In 10 mins','delay_1h'=>'In 1 hour',
        'path_ph'=>'Type path and hit Enter...','pwd'=>'Password','pwd_ph'=>'Empty = No Password','sel_all'=>'Select All','batch'=>'Batch','del_sel'=>'Delete Selected','drag_tip'=>'Drop to Upload',
        'edit'=>'Edit','set_title'=>'Settings','share_entry'=>'Share Entry Filename',
        'share_entry_tip'=>'Entry file used in share links (e.g. share.php). Leave blank to auto-generate. Old s-*.php entry links remain compatible.',
        'share_link_fmt'=>'Link format: ','entry_opt'=>'Entry File (optional)','entry_opt_ph'=>'Blank = global entry',
        'entry_tip'=>'Optionally set a dedicated entry filename for this share. Blank uses the global entry.',
        'tok_tip'=>'Custom path allows letters, digits, - and _ only, length 1-128.','tok_ph'=>'Letters, digits, - and _, 1-128',
        'pwd_set'=>'Password is set; leave blank to keep it','pwd_set_short'=>'Password set; blank keeps it','pwd_none'=>'No password set','pwd_keep'=>'Leave blank to keep current password','pwd_clear'=>'Clear password',
        'saving'=>'Saving...','loading'=>'Loading...','unsaved'=>'Unsaved changes','save_ok'=>'Saved','save_fail'=>'Save failed','load_fail'=>'Load failed',
        'too_large'=>'File too large to edit online',
        'token_invalid'=>'Invalid custom path: letters, digits, - and _ only, length 1-128',
        'token_exists'=>'This custom path is already used by another share',
        'entry_invalid'=>'Invalid entry filename or conflicts with an existing file (letters, digits, -, _, ending with .php)',
        'file_not_found'=>'File not found','share_not_found'=>'Share not found or already removed','settings_saved'=>'Settings saved','editor'=>'Online Editor','chars'=>'chars',
        'show'=>'Show','hide'=>'Hide','created_at'=>'Created','last_access'=>'Last access','access_log'=>'Access Log','no_access'=>'No access yet',
        'cp_direct'=>'Copy Direct','qr'=>'QR Code','qr_title'=>'Share QR Code','download_qr'=>'Download QR','direct_copied'=>'Direct link copied','qr_fail'=>'QR generation failed',
        'batch_share'=>'Batch Share','batch_unshare'=>'Batch Unshare','batch_share_done'=>'Created {n} share(s), skipped {s}','batch_unshare_done'=>'Removed {n} share(s)',
        'checking'=>'Checking...','check_failed'=>'Check failed, please retry',
        'find'=>'Find & Replace','find_ph'=>'Find','repl_ph'=>'Replace with','find_next'=>'Find next','replace'=>'Replace','replace_all'=>'Replace all','case_sensitive'=>'Case sensitive',
        'encoding'=>'Encoding','reload'=>'Reload','no_matches'=>'No matches','replaced_n'=>'Replaced {n}','match_n'=>'{n} matches','lines'=>'lines','backed_up'=>'backed up',
        'editor_max'=>'Max editable file size (MB)','editor_max_hint'=>'Range 1–50 MB, default 2 MB','editor_backup'=>'Auto backup before save','editor_backup_hint'=>'Backs up the original file before editor save; cleaned by the rules below',
        'default_sort'=>'Default Sort','sort_name_asc'=>'Name A→Z','sort_name_desc'=>'Name Z→A','sort_time_desc'=>'Modified newest','sort_time_asc'=>'Modified oldest','sort_size_desc'=>'Size largest','sort_size_asc'=>'Size smallest',
        'backup_max'=>'Max backups per file','backup_max_hint'=>'Default 3; oldest removed when exceeded',
        'backup_retention'=>'Backup retention (days)','backup_retention_hint'=>'Default 7 days; non-latest backups expire automatically',
        'backup_recycle'=>'Recycle bin retention (days)','backup_recycle_hint'=>'Default 7 days; backups of deleted files kept 7 days before purge',
        'backup_keep_latest'=>'Keep newest backup forever','backup_keep_latest_hint'=>'Only the newest backup ignores the retention period',
        'backups'=>'Backups','versions'=>'Version History','backup_title'=>'Backup Manager','no_backups'=>'No backups','restore'=>'Restore','delete'=>'Delete',
        'restore_confirm'=>'Restore this version? The current file content will be overwritten.','delete_backup_confirm'=>'Delete this backup? This cannot be undone.',
        'recycle_bin'=>'Recycle Bin','active_backups'=>'File Backups','deleted_at'=>'Deleted','expires_at'=>'Expires','permanent_badge'=>'Kept forever','latest_badge'=>'Latest',
        'days_left'=>'{n} days left','backup_restored'=>'Restored to selected version','backup_deleted'=>'Backup deleted','legacy_backup'=>'Legacy backup (no path info)',
        'trash_empty'=>'Recycle bin is empty','backup_none'=>'No backups for this file','backup_rule_summary'=>'Max {m} · non-latest kept {d} days · newest forever · recycle bin {r} days',
    ],
    'de' => [
        'home'=>'Startseite','back'=>'Zurück','up'=>'Datei hochladen','up_folder'=>'Ordner','new'=>'Neuer Ordner','cr'=>'Erstellen','nm'=>'Name','sz'=>'Größe','tm'=>'Geändert','ac'=>'Aktionen',
        'dl'=>'Herunterladen','rn'=>'Umbenennen','cp'=>'Kopieren','mv'=>'Verschieben','rm'=>'Löschen','sh'=>'Teilen','emp'=>'Leeres Verzeichnis','tip'=>'Aktion bestätigen','lnk'=>'Direktlink','cpl'=>'Link kopieren',
        'ok'=>'OK','cc'=>'Abbrechen','tar'=>'Zielpfad','sh_m'=>'Freigabe-Manager','sh_new'=>'Neue Freigabe','sh_up'=>'Einstellungen aktualisieren','sh_rnd'=>'Zufällig','sh_cus'=>'Benutzerdefiniert',
        'sh_del'=>'Freigabe aufheben','sh_ok'=>'Link kopiert','exp'=>'Gültig für','uses'=>'Nutzung','unlimited'=>'Unbegrenzt','days'=>'Tage','hours'=>'Stunden','mins'=>'Minuten',
        'max_uses'=>'Max. Aufrufe','set'=>'Einstellungen','link_copied'=>'Link kopiert','exp_never'=>'Nie','exp_1d'=>'1 Tag','exp_7d'=>'7 Tage','exp_30d'=>'30 Tage',
        'uses_1'=>'1 Aufruf','uses_5'=>'5 Aufrufe','uses_10'=>'10 Aufrufe','uses_50'=>'50 Aufrufe','custom'=>'Benutzerdefiniert','sharing'=>'Freigabe-Einstellungen','save'=>'Speichern','modify'=>'Freigabe bearbeiten',
        'log_title'=>'Aktivitätsprotokoll','log_download'=>'Download-Log','log_clear'=>'Protokoll leeren','st_exp'=>'ABGELAUFEN','st_ok'=>'FREIGEGEBEN','st_wait'=>'WARTEND','stat'=>'Statistiken',
        'exp_at'=>'Ablaufdatum','start_at'=>'Startet am','used'=>'Genutzt','delay'=>'Startverzögerung','delay_none'=>'Sofort','delay_10m'=>'In 10 Min.','delay_1h'=>'In 1 Std.',
        'path_ph'=>'Pfad eingeben + Enter...','pwd'=>'Passwort','pwd_ph'=>'Leerlassen = kein Passwort','sel_all'=>'Alle auswählen','batch'=>'Massenaktion','del_sel'=>'Auswahl löschen','drag_tip'=>'Hierher ziehen zum Hochladen',
        'edit'=>'Bearbeiten','set_title'=>'Systemeinstellungen','share_entry'=>'Name der Freigabe-Einstiegsdatei',
        'share_entry_tip'=>'Einstiegsdatei für Freigabelinks (z. B. share.php). Leer lassen zum automatischen Erzeugen. Änderungen gelten sofort für neue Links; alte s-*.php-Links bleiben kompatibel.',
        'share_link_fmt'=>'Link-Format: ','entry_opt'=>'Einstiegsdatei (optional)','entry_opt_ph'=>'Leer = globale Einstiegsdatei',
        'entry_tip'=>'Optionale eigene Einstiegsdatei für diese Freigabe. Leer lassen für die globale Einstiegsdatei.',
        'tok_tip'=>'Benutzerdefinierter Pfad: nur Buchstaben, Ziffern, - und _, Länge 1-128.','tok_ph'=>'Buchstaben, Ziffern, -, _, 1-128',
        'pwd_set'=>'Passwort ist gesetzt; leer lassen zum Beibehalten','pwd_set_short'=>'Passwort gesetzt; leer = unverändert','pwd_none'=>'Kein Passwort gesetzt','pwd_keep'=>'Leer lassen zum Beibehalten des aktuellen Passworts','pwd_clear'=>'Passwort löschen',
        'saving'=>'Speichern...','loading'=>'Laden...','unsaved'=>'Ungespeicherte Änderungen','save_ok'=>'Gespeichert','save_fail'=>'Speichern fehlgeschlagen','load_fail'=>'Laden fehlgeschlagen',
        'too_large'=>'Datei zu groß für die Online-Bearbeitung',
        'token_invalid'=>'Ungültiger benutzerdefinierter Pfad: nur Buchstaben, Ziffern, - und _, Länge 1-128',
        'token_exists'=>'Dieser benutzerdefinierte Pfad wird bereits von einer anderen Freigabe verwendet',
        'entry_invalid'=>'Ungültiger Einstiegsdateiname oder Konflikt mit vorhandener Datei (Buchstaben, Ziffern, -, _, Endung .php)',
        'file_not_found'=>'Datei nicht gefunden','share_not_found'=>'Freigabe nicht gefunden oder bereits gelöscht','settings_saved'=>'Einstellungen gespeichert','editor'=>'Online-Editor','chars'=>'Zeichen',
        'show'=>'Anzeigen','hide'=>'Ausblenden','created_at'=>'Erstellt','last_access'=>'Letzter Zugriff','access_log'=>'Zugriffsprotokoll','no_access'=>'Noch kein Zugriff',
        'cp_direct'=>'Direktlink kopieren','qr'=>'QR-Code','qr_title'=>'Freigabe-QR-Code','download_qr'=>'QR-Code herunterladen','direct_copied'=>'Direktlink kopiert','qr_fail'=>'QR-Code-Erzeugung fehlgeschlagen',
        'batch_share'=>'Massenfreigabe','batch_unshare'=>'Massenfreigabe aufheben','batch_share_done'=>'{n} Freigabe(n) erstellt, {s} übersprungen','batch_unshare_done'=>'{n} Freigabe(n) entfernt',
        'checking'=>'Prüfe...','check_failed'=>'Prüfung fehlgeschlagen, bitte erneut versuchen',
        'find'=>'Suchen & Ersetzen','find_ph'=>'Suchen','repl_ph'=>'Ersetzen durch','find_next'=>'Weitersuchen','replace'=>'Ersetzen','replace_all'=>'Alle ersetzen','case_sensitive'=>'Groß-/Kleinschreibung beachten',
        'encoding'=>'Kodierung','reload'=>'Neu laden','no_matches'=>'Keine Treffer','replaced_n'=>'{n} ersetzt','match_n'=>'{n} Treffer','lines'=>'Zeilen','backed_up'=>'gesichert',
        'editor_max'=>'Maximale Dateigröße (MB)','editor_max_hint'=>'Bereich 1–50 MB, Standard 2 MB','editor_backup'=>'Automatische Sicherung vor dem Speichern','editor_backup_hint'=>'Sichert die Originaldatei vor dem Speichern im Editor; Bereinigung nach den Regeln unten',
        'default_sort'=>'Standardsortierung','sort_name_asc'=>'Name A→Z','sort_name_desc'=>'Name Z→A','sort_time_desc'=>'Geändert neueste','sort_time_asc'=>'Geändert älteste','sort_size_desc'=>'Größe größte','sort_size_asc'=>'Größe kleinste',
        'backup_max'=>'Max. Sicherungen pro Datei','backup_max_hint'=>'Standard 3; älteste wird bei Überschreitung entfernt',
        'backup_retention'=>'Aufbewahrung (Tage)','backup_retention_hint'=>'Standard 7 Tage; nicht neueste Sicherungen laufen ab',
        'backup_recycle'=>'Papierkorb nach Dateilöschung (Tage)','backup_recycle_hint'=>'Standard 7 Tage; Sicherungen gelöschter Dateien bleiben 7 Tage',
        'backup_keep_latest'=>'Neueste Sicherung dauerhaft behalten','backup_keep_latest_hint'=>'Nur die neueste Sicherung unterliegt nicht dem Ablauf',
        'backups'=>'Sicherungen','versions'=>'Versionsverlauf','backup_title'=>'Sicherungsverwaltung','no_backups'=>'Keine Sicherungen','restore'=>'Wiederherstellen','delete'=>'Löschen',
        'restore_confirm'=>'Diese Version wiederherstellen? Der aktuelle Dateiinhalt wird überschrieben.','delete_backup_confirm'=>'Diese Sicherung löschen? Dies kann nicht rückgängig gemacht werden.',
        'recycle_bin'=>'Papierkorb','active_backups'=>'Dateisicherungen','deleted_at'=>'Gelöscht','expires_at'=>'Gültig bis','permanent_badge'=>'Dauerhaft','latest_badge'=>'Neueste',
        'days_left'=>'Noch {n} Tage','backup_restored'=>'Auf ausgewählte Version wiederhergestellt','backup_deleted'=>'Sicherung gelöscht','legacy_backup'=>'Alte Sicherung (ohne Pfadinfo)',
        'trash_empty'=>'Papierkorb ist leer','backup_none'=>'Keine Sicherungen für diese Datei','backup_rule_summary'=>'Max {m} · nicht neueste {d} Tage · neueste dauerhaft · Papierkorb {r} Tage',
    ],
];
if(isset($_GET['l']) && in_array($_GET['l'], ['cn', 'en', 'de'], true)){
    setcookie('l', $_GET['l'], time() + 31536000, '/');
    header('Location: ' . BASE . '/' . S_NAME);
    exit;
}
function T($k){ global $L, $lang; return $L[$lang][$k] ?? ($L['en'][$k] ?? $k); }

// --- Log Actions ---
if(isset($_GET['log_action'])){
    if($_GET['log_action'] === 'download' && LOG_ENABLED){
        $log_file = LOG_PATH . '/' . date('Y-m-d') . '.log';
        if(file_exists($log_file)){
            header('Content-Type: text/plain; charset=utf-8');
            header('Content-Disposition: attachment; filename="log-' . date('Y-m-d') . '.txt"');
            readfile($log_file);
            exit;
        }
    } elseif($_GET['log_action'] === 'clear' && LOG_ENABLED){
        $log_file = LOG_PATH . '/' . date('Y-m-d') . '.log';
        if(file_exists($log_file)){
            @file_put_contents($log_file, '');
            log_action('LOG_CLEAR', 'Logs cleared', $u);
            header('Location: ' . BASE . '/' . S_NAME);
            exit;
        }
    }
}

if(isset($_GET['backup_action']) || isset($_POST['backup_action'])){
    backup_handle_request();
    exit;
}

$dav = new Dav();
if($_SERVER['REQUEST_METHOD'] === 'POST'){
    if(empty($_POST) && empty($_FILES) && intval($_SERVER['CONTENT_LENGTH'] ?? 0) > 0){
        $wantsJson = !empty($_SERVER['HTTP_X_REQUESTED_WITH']) || strpos($_SERVER['HTTP_ACCEPT'] ?? '', 'application/json') !== false;
        http_response_code(413);
        if($wantsJson){
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['ok' => false, 'error' => 'POST body exceeds server limit (post_max_size=' . ini_get('post_max_size') . ')']);
        } else {
            echo 'Payload Too Large';
        }
        exit;
    }
    if(isset($_FILES['f']) || isset($_POST['md']) || isset($_POST['act']) || isset($_POST['s_act']) || isset($_POST['set_act'])) $dav->handleBrowser();
    else $dav->serve();
} else {
    $dav->serve();
}

// --- Core Class ---
class Dav {
    private $uri, $davBase, $req, $path;

    public function __construct(){
        $script = (string)($_SERVER['SCRIPT_NAME'] ?? '');
        $script = '/' . ltrim(str_replace('\\', '/', $script), '/');
        if($script === '/' || $script === '/.') $script = '/' . S_NAME;
        $dirBase = str_replace('\\', '/', dirname($script));
        if($dirBase === '/' || $dirBase === '.' || $dirBase === '\\') $dirBase = '';
        else $dirBase = rtrim($dirBase, '/');
        $this->uri = $script; // UI / management links always use the script path
        $u = rawurldecode((string)(explode('?', (string)($_SERVER['REQUEST_URI'] ?? '/'))[0] ?? '/'));
        if($u === '') $u = '/';
        $req = null;
        if($script !== '/' && ($u === $script || strpos($u, $script . '/') === 0)){
            // Standard access: https://host/index.php/... or https://host/webdav.php/...
            $this->davBase = $script;
            $req = substr($u, strlen($script));
        } else {
            $rel = ltrim($u, '/');
            $seg = explode('/', $rel)[0] ?? '';
            $isEntry = ($seg !== '' && (in_array($seg, all_share_entries(), true) || preg_match('/^s-[a-zA-Z0-9_-]+\.php$/i', $seg)));
            if($isEntry && strpos($rel, '/') !== false){
                // Management UI browsed through a rewritten share entry (e.g. /share.php/docs)
                $this->davBase = $script;
                $req = substr($rel, strlen($seg));
            } elseif($dirBase === '' || $u === $dirBase || strpos($u, $dirBase . '/') === 0){
                // Directory-index / front-controller access: https://host/ (or https://host/dav/)
                // Advertise hrefs relative to this base so clients do not see a virtual "index.php" folder.
                $this->davBase = $dirBase;
                $req = ($dirBase === '') ? $u : substr($u, strlen($dirBase));
            } elseif($isEntry){
                $this->davBase = $script;
                $req = substr($rel, strlen($seg));
            } else {
                $this->davBase = $script;
                $req = $u;
            }
        }
        $this->req = rtrim((string)$req, '/');
        if($this->req === '') $this->req = '/';
        if($this->req[0] !== '/') $this->req = '/' . $this->req;
        $this->path = $this->cleanPath($this->req);
    }
    private function stripDavBase($path){
        $path = (string)$path;
        if($path === '') return null;
        $bases = [$this->davBase];
        if($this->uri !== $this->davBase) $bases[] = $this->uri;
        foreach($bases as $b){
            if($b === ''){
                if($path[0] === '/') return $path;
                continue;
            }
            if($path === $b) return '/';
            if(strpos($path, $b . '/') === 0) return substr($path, strlen($b));
        }
        return null;
    }
    private function cleanPath($req){
        $parts = array_filter(explode('/', trim((string)$req, '/')), function($p){ return $p !== '' && $p !== '.' && $p !== '..'; });
        $clean = [];
        foreach($parts as $part){
            if($this->isDenied($part)) continue;
            $clean[] = $part;
        }
        return S_PATH . ($clean ? '/' . implode('/', $clean) : '');
    }
    private function checkCsrf(){
        return isset($_POST['t']) && is_string($_POST['t']) && hash_equals($_SESSION['t'], $_POST['t']);
    }
    private function wantsJson(){
        return !empty($_POST['ajax']) || strtolower($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') === 'xmlhttprequest' || strpos($_SERVER['HTTP_ACCEPT'] ?? '', 'application/json') !== false;
    }
    private function jsonOut($data, $code = 200){
        http_response_code($code);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode($data, JSON_UNESCAPED_UNICODE);
        exit;
    }
    private function isDenied($n){
        return in_array($n, DENY, true) || preg_match('/[\/\\\\:\*\?"<>\|\x00-\x1F]/', (string)$n);
    }
    private function back($q = ''){
        $d = isset($_POST['cur_dir']) ? (string)$_POST['cur_dir'] : $this->req;
        $pathParts = array_filter(explode('/', trim($d, '/')), function($p){ return $p !== '' && $p !== '.' && $p !== '..'; });
        $pathUrl = $pathParts ? '/' . implode('/', array_map('rawurlencode', $pathParts)) : '';
        header('Location: ' . BASE . '/' . S_NAME . $pathUrl . $q);
        exit;
    }
    private function flashBack($type, $msg, $q = ''){
        $_SESSION['flash'] = ['type' => $type, 'msg' => $msg];
        $this->back($q);
    }
    private function cleanShare($p){
        if(!file_exists(SHARE_F)) return;
        $s = shares_load();
        if(!$s) return;
        $rel = str_replace('\\', '/', ltrim(substr($p, strlen(S_PATH)), '/\\'));
        if($rel === '') return;
        $ch = false;
        foreach($s as $k => $v){
            if(!is_array($v) || !isset($v['path'])) continue;
            if($v['path'] === $rel || strpos($v['path'], $rel . '/') === 0){ unset($s[$k]); $ch = true; }
        }
        if($ch){ shares_save($s); write_htaccess(); }
    }
    private function safeDel($p, $d = 0){
        if($d > 20) return false;
        if(!file_exists($p) && !is_link($p)) return false;
        $realStore = realpath(S_PATH);
        if($realStore === false) return false;
        if(is_link($p)) return @unlink($p);
        $rp = realpath($p);
        if($rp === false || ($rp !== $realStore && strpos($rp, $realStore . DIRECTORY_SEPARATOR) !== 0)) return false;
        if(is_dir($p)){
            $it = @scandir($p);
            if($it === false) return false;
            foreach($it as $i){
                if($i === '.' || $i === '..') continue;
                if(!$this->safeDel($p . '/' . $i, $d + 1)) return false;
            }
            return @rmdir($p);
        }
        return @unlink($p);
    }
    private function safeCopy($s, $d, $dp = 0){
        if($dp > 20 || is_link($s)) return false;
        if(is_dir($s)){
            if(!file_exists($d) && !@mkdir($d, 0755, true)) return false;
            $it = @scandir($s);
            if($it === false) return false;
            $r = true;
            foreach($it as $i){
                if($i === '.' || $i === '..') continue;
                $r = $this->safeCopy($s . '/' . $i, $d . '/' . $i, $dp + 1) && $r;
            }
            return $r;
        }
        return @copy($s, $d);
    }

    public function serve(){
        try {
            switch($_SERVER['REQUEST_METHOD']){
                case 'GET': $this->GET(); break;
                case 'PUT': $this->PUT(); break;
                case 'DELETE': $this->DELETE(); break;
                case 'MKCOL': $this->MKCOL(); break;
                case 'PROPFIND': $this->PROP(); break;
                case 'COPY': $this->COPY(); break;
                case 'MOVE': $this->MOVE(); break;
                case 'LOCK': $this->LOCK(); break;
                case 'UNLOCK': $this->UNLOCK(); break;
                case 'OPTIONS':
                    header('DAV: 1,2');
                    header('Allow: OPTIONS,GET,HEAD,DELETE,PROPFIND,PUT,MKCOL,COPY,MOVE,LOCK,UNLOCK');
                    exit;
                case 'HEAD': $this->HEAD(); break;
                default: http_response_code(405);
            }
        } catch(Exception $e){
            http_response_code(500);
            log_action('SERVER_ERROR', $e->getMessage(), '', 'error');
        }
    }

    public function handleBrowser(){
        global $u;
        if(!$this->checkCsrf()){
            if($this->wantsJson()) $this->jsonOut(['ok' => false, 'error' => 'CSRF token mismatch'], 403);
            die('CSRF');
        }

        if(isset($_FILES['f'])){
            $fa = $_FILES['f'];
            $count = is_array($fa['name']) ? count($fa['name']) : 1;
            for($i = 0; $i < $count; $i++){
                $rawName = is_array($fa['name']) ? $fa['name'][$i] : $fa['name'];
                $tmp = is_array($fa['tmp_name']) ? $fa['tmp_name'][$i] : $fa['tmp_name'];
                $err = is_array($fa['error']) ? $fa['error'][$i] : $fa['error'];
                $n = basename((string)$rawName);
                if($err === UPLOAD_ERR_OK && $n !== '' && !$this->isDenied($n) && is_uploaded_file($tmp)){
                    $target = $this->path . '/' . $n;
                    if(@move_uploaded_file($tmp, $target)){
                        @chmod($target, 0644);
                        log_action('UPLOAD', 'File: ' . $n, $u);
                    }
                }
            }
        } elseif(isset($_POST['md']) && ($d = trim((string)$_POST['md'])) !== '' && !$this->isDenied($d)){
            @mkdir($this->path . '/' . $d, 0755, true);
            log_action('CREATE_DIR', 'Dir: ' . $d, $u);
        } elseif(isset($_POST['act'])){
            $act = (string)$_POST['act'];
            if($act === 'save'){ $this->saveText(); return; }
            if(in_array($act, ['save_begin', 'save_chunk', 'save_finish', 'save_abort'], true)){ $this->saveChunkAction($act); return; }
            if(isset($_POST['n'])){
                $names = is_array($_POST['n']) ? $_POST['n'] : [$_POST['n']];
                foreach($names as $n){
                    $n = basename((string)$n);
                    if($n === '' || $this->isDenied($n)) continue;
                    $t = $this->path . '/' . $n;
                    if(!file_exists($t) && !is_link($t)) continue;

                    $oldRel = str_replace('\\', '/', ltrim(substr($t, strlen(S_PATH)), '/\\'));
                    if($act === 'rn'){
                        $nn = trim((string)($_POST['nn'] ?? ''));
                        if($nn !== '' && !$this->isDenied($nn) && !file_exists(dirname($t) . '/' . $nn)){
                            $newPath = dirname($t) . '/' . $nn;
                            if(@rename($t, $newPath)){
                                $newRel = str_replace('\\', '/', ltrim(substr($newPath, strlen(S_PATH)), '/\\'));
                                backup_update_paths($oldRel, $newRel);
                                $this->cleanShare($t);
                                log_action('RENAME', $n . '->' . $nn, $u);
                            }
                        }
                    } elseif($act === 'rm'){
                        if($this->safeDel($t)){
                            backup_mark_deleted($oldRel);
                            $this->cleanShare($t);
                            log_action('DELETE', $n, $u);
                        }
                    } elseif($act === 'cp' || $act === 'mv'){
                        $tg = trim((string)($_POST['tg'] ?? ''));
                        if($tg === '') continue;
                        $dstDir = $this->cleanPath('/' . ltrim(str_replace('\\', '/', $tg), '/'));
                        $dst = $dstDir . '/' . $n;
                        if($this->isDenied(basename($dst))) continue;
                        if($act === 'mv' && is_dir($t) && ($dst === $t || strpos($dst, $t . '/') === 0)) continue;
                        if(!is_dir($dstDir)) @mkdir($dstDir, 0755, true);
                        if($act === 'mv'){
                            if(@rename($t, $dst) || ($this->safeCopy($t, $dst) && $this->safeDel($t))){
                                $newRel = str_replace('\\', '/', ltrim(substr($dst, strlen(S_PATH)), '/\\'));
                                backup_update_paths($oldRel, $newRel);
                                $this->cleanShare($t);
                                log_action('MOVE', $n . ' to ' . $tg, $u);
                            }
                        } else {
                            if($this->safeCopy($t, $dst)) log_action('COPY', $n . ' to ' . $tg, $u);
                        }
                    }
                }
            }
        } elseif(isset($_POST['s_act'])){
            $this->handleShareAction();
        } elseif(isset($_POST['set_act'])){
            $this->handleSettingAction();
        }
        $this->back();
    }

    private function saveText(){
        global $u;
        $n = basename((string)($_POST['n'] ?? ''));
        if(isset($_POST['content_b64'])){
            $decoded = base64_decode((string)$_POST['content_b64'], true);
            if($decoded === false) $this->jsonOut(['ok' => false, 'error' => 'Invalid content encoding'], 400);
            $content = $decoded;
        } else {
            $content = isset($_POST['content']) ? (string)$_POST['content'] : '';
        }
        $enc = normalize_encoding($_POST['enc'] ?? 'UTF-8');
        if($enc === '') $enc = 'UTF-8';
        if($n === '' || $this->isDenied($n)) $this->jsonOut(['ok' => false, 'error' => 'Invalid file name'], 400);
        $target = $this->path . '/' . $n;
        if(!is_file($target)) $this->jsonOut(['ok' => false, 'error' => 'File not found'], 404);
        if(!is_text_file($n)) $this->jsonOut(['ok' => false, 'error' => 'Not an editable text file'], 400);
        $limit = edit_max_bytes();
        if(strlen($content) > $limit) $this->jsonOut(['ok' => false, 'error' => 'File too large'], 413);
        $writeData = convert_from_utf8($content, $enc);
        if($writeData === false) $this->jsonOut(['ok' => false, 'error' => 'Encoding conversion unavailable'], 400);
        if(strlen($writeData) > $limit) $this->jsonOut(['ok' => false, 'error' => 'File too large'], 413);
        $res = $this->finishEditorSave($target, $n, $enc, $writeData, null);
        $this->jsonOut($res);
    }

    private function finishEditorSave($target, $n, $enc, $writeData = null, $partFile = null){
        global $u;
        $limit = edit_max_bytes();
        if($partFile !== null){
            $sizeNow = @filesize($partFile);
            if($sizeNow === false) $this->jsonOut(['ok' => false, 'error' => 'Temp file missing'], 500);
            if($sizeNow > $limit) $this->jsonOut(['ok' => false, 'error' => 'File too large'], 413);
        } else {
            if(strlen((string)$writeData) > $limit) $this->jsonOut(['ok' => false, 'error' => 'File too large'], 413);
        }
        $backup = '';
        if(editor_backup_enabled()){
            $rel = str_replace('\\', '/', ltrim(substr($target, strlen(S_PATH)), '/\\'));
            $backup = backup_editor_file($target, $rel);
        }
        if($partFile !== null){
            if(!@rename($partFile, $target)){
                $data = @file_get_contents($partFile);
                if($data === false || @file_put_contents($target, $data, LOCK_EX) === false){
                    $this->jsonOut(['ok' => false, 'error' => 'Write failed'], 500);
                }
                @unlink($partFile);
            }
            @chmod($target, 0644);
            $bytes = @filesize($target);
            if($bytes === false) $bytes = 0;
        } else {
            $bytes = @file_put_contents($target, (string)$writeData, LOCK_EX);
            if($bytes === false) $this->jsonOut(['ok' => false, 'error' => 'Write failed'], 500);
        }
        @touch($target);
        clearstatcache(true, $target);
        log_action('FILE_EDIT', 'File: ' . $n . ' (' . $bytes . ' bytes, ' . $enc . ')', $u);
        $size = filesize($target);
        return [
            'ok' => true,
            'bytes' => $bytes,
            'size' => $size,
            'size_h' => $this->size($size),
            'mtime' => date('Y-m-d H:i', filemtime($target)),
            'enc' => $enc,
            'backup' => $backup !== '',
        ];
    }

    private function saveChunkAction($act){
        // Release the session lock early so parallel chunk requests can run concurrently
        if(session_status() === PHP_SESSION_ACTIVE) session_write_close();
        $dir = edit_tmp_dir();
        if($dir === '') $this->jsonOut(['ok' => false, 'error' => 'Temp dir not writable'], 500);

        if($act === 'save_begin'){
            $n = basename((string)($_POST['n'] ?? ''));
            $enc = normalize_encoding($_POST['enc'] ?? 'UTF-8');
            if($enc === '') $enc = 'UTF-8';
            $totalBytes = max(0, intval($_POST['total_bytes'] ?? 0));
            $totalChunks = max(1, intval($_POST['total_chunks'] ?? 1));
            if($totalChunks > 20000) $this->jsonOut(['ok' => false, 'error' => 'Too many chunks'], 400);
            if($n === '' || $this->isDenied($n)) $this->jsonOut(['ok' => false, 'error' => 'Invalid file name'], 400);
            $target = $this->path . '/' . $n;
            if(!is_file($target)) $this->jsonOut(['ok' => false, 'error' => 'File not found'], 404);
            if(!is_text_file($n)) $this->jsonOut(['ok' => false, 'error' => 'Not an editable text file'], 400);
            if($totalBytes > edit_max_bytes()) $this->jsonOut(['ok' => false, 'error' => 'File too large'], 413);
            edit_cleanup_stale();
            $id = bin2hex(random_bytes(16));
            $meta = [
                'n' => $n,
                'enc' => $enc,
                'total_chunks' => $totalChunks,
                'sid' => hash('sha256', session_id()),
                'created' => time(),
            ];
            $metaPath = $dir . '/' . $id . '.json';
            if(@file_put_contents($metaPath, json_encode($meta), LOCK_EX) === false){
                $this->jsonOut(['ok' => false, 'error' => 'Temp meta create failed'], 500);
            }
            $this->jsonOut(['ok' => true, 'upload_id' => $id]);
        }

        $id = (string)($_POST['upload_id'] ?? '');
        if(!edit_upload_id_valid($id)) $this->jsonOut(['ok' => false, 'error' => 'Invalid upload id'], 400);
        $metaPath = $dir . '/' . $id . '.json';
        $meta = is_file($metaPath) ? json_decode((string)@file_get_contents($metaPath), true) : null;
        if(!is_array($meta) || !hash_equals((string)($meta['sid'] ?? ''), hash('sha256', session_id()))){
            $this->jsonOut(['ok' => false, 'error' => 'Upload session expired'], 404);
        }

        if($act === 'save_abort'){
            $this->cleanupEditUpload($dir, $id);
            $this->jsonOut(['ok' => true]);
        }

        if($act === 'save_chunk'){
            // Chunks may arrive in any order (parallel upload); each chunk is stored separately
            $idx = intval($_POST['index'] ?? -1);
            $totalChunks = intval($meta['total_chunks'] ?? 0);
            if($idx < 0 || $totalChunks < 1 || $idx >= $totalChunks) $this->jsonOut(['ok' => false, 'error' => 'Invalid chunk index'], 400);
            if(isset($_POST['data_b64'])){
                $decoded = base64_decode((string)$_POST['data_b64'], true);
                if($decoded === false) $this->jsonOut(['ok' => false, 'error' => 'Invalid chunk encoding'], 400);
                $data = $decoded;
            } else {
                $data = isset($_POST['data']) ? (string)$_POST['data'] : '';
            }
            $enc = (string)($meta['enc'] ?? 'UTF-8');
            $converted = convert_from_utf8($data, $enc);
            if($converted === false) $this->jsonOut(['ok' => false, 'error' => 'Encoding conversion unavailable'], 400);
            if(strlen($converted) > edit_max_bytes()) $this->jsonOut(['ok' => false, 'error' => 'File too large'], 413);
            $chunkPath = $dir . '/' . $id . '.' . $idx . '.chunk';
            $w = @file_put_contents($chunkPath, $converted, LOCK_EX);
            if($w === false) $this->jsonOut(['ok' => false, 'error' => 'Write failed'], 500);
            $this->jsonOut(['ok' => true, 'index' => $idx]);
        }

        if($act === 'save_finish'){
            $total = intval($meta['total_chunks'] ?? 0);
            if($total < 1) $this->jsonOut(['ok' => false, 'error' => 'Invalid upload'], 400);
            if(isset($_POST['total_chunks']) && intval($_POST['total_chunks']) !== $total){
                $this->cleanupEditUpload($dir, $id);
                $this->jsonOut(['ok' => false, 'error' => 'Incomplete upload'], 400);
            }
            $n = (string)($meta['n'] ?? '');
            if($n === '' || $this->isDenied($n)) $this->jsonOut(['ok' => false, 'error' => 'Invalid file name'], 400);
            $target = $this->path . '/' . $n;
            if(!is_file($target)){
                $this->cleanupEditUpload($dir, $id);
                $this->jsonOut(['ok' => false, 'error' => 'File not found'], 404);
            }
            $enc = (string)($meta['enc'] ?? 'UTF-8');
            $fullPath = $dir . '/' . $id . '.full';
            $out = @fopen($fullPath, 'wb');
            if(!$out){
                $this->cleanupEditUpload($dir, $id);
                $this->jsonOut(['ok' => false, 'error' => 'Temp file create failed'], 500);
            }
            $limit = edit_max_bytes();
            $totalBytes = 0;
            $okAll = true;
            $tooBig = false;
            $in = null;
            for($i = 0; $i < $total; $i++){
                $cp = $dir . '/' . $id . '.' . $i . '.chunk';
                if(!is_file($cp)){ $okAll = false; break; }
                $in = @fopen($cp, 'rb');
                if(!$in){ $okAll = false; break; }
                while(!feof($in)){
                    $buf = fread($in, 65536);
                    if($buf === false) break;
                    if($buf !== ''){
                        $totalBytes += strlen($buf);
                        if($totalBytes > $limit){ $tooBig = true; $okAll = false; break 2; }
                        if(@fwrite($out, $buf) === false){ $okAll = false; break 2; }
                    }
                }
                fclose($in);
                $in = null;
            }
            if(is_resource($in)) fclose($in);
            fclose($out);
            if(!$okAll){
                @unlink($fullPath);
                $this->cleanupEditUpload($dir, $id);
                $this->jsonOut(['ok' => false, 'error' => $tooBig ? 'File too large' : 'Incomplete upload'], $tooBig ? 413 : 400);
            }
            $res = $this->finishEditorSave($target, $n, $enc, null, $fullPath);
            $this->cleanupEditUpload($dir, $id);
            $this->jsonOut($res);
        }

        $this->jsonOut(['ok' => false, 'error' => 'Unknown action'], 400);
    }

    private function cleanupEditUpload($dir, $id){
        $files = glob($dir . '/' . $id . '.*');
        if(!is_array($files)) return;
        foreach($files as $f){
            if(basename($f) === '.htaccess') continue;
            @unlink($f);
        }
    }

    private function handleShareAction(){
        global $u;
        $sa = (string)($_POST['s_act'] ?? '');
        $n = basename((string)($_POST['n'] ?? ''));
        $rel = str_replace('\\', '/', ltrim(substr($this->path . '/' . $n, strlen(S_PATH)), '/\\'));
        $s = shares_load();

        if($sa === 'check'){
            $nt = trim((string)($_POST['ntok'] ?? ''));
            $ot = (string)($_POST['otok'] ?? '');
            $entryRaw = trim((string)($_POST['entry'] ?? ''));
            $res = ['ok' => true, 'token_ok' => true, 'entry_ok' => true, 'token_msg' => '', 'entry_msg' => ''];
            if(!valid_share_token($nt)){
                $res['token_ok'] = false; $res['token_msg'] = T('token_invalid');
            } elseif($nt !== $ot && isset($s[$nt])){
                $res['token_ok'] = false; $res['token_msg'] = T('token_exists');
            }
            if($entryRaw !== ''){
                $en = valid_entry_name($entryRaw);
                if($en === false){ $res['entry_ok'] = false; $res['entry_msg'] = T('entry_invalid'); }
            }
            $res['ok'] = $res['token_ok'] && $res['entry_ok'];
            $this->jsonOut($res);
        }

        if($sa === 'batch_share' || $sa === 'batch_unshare'){
            $names = (isset($_POST['n']) && is_array($_POST['n'])) ? $_POST['n'] : [];
            $cnt = 0; $skip = 0; $changed = false;
            if($sa === 'batch_share'){
                $existingPaths = [];
                foreach($s as $v){ if(is_array($v) && isset($v['path'])) $existingPaths[$v['path']] = true; }
                foreach($names as $raw){
                    $bn = basename((string)$raw);
                    if($bn === '' || $this->isDenied($bn)){ $skip++; continue; }
                    $fp = $this->path . '/' . $bn;
                    if(!is_file($fp)){ $skip++; continue; }
                    $r = str_replace('\\', '/', ltrim(substr($fp, strlen(S_PATH)), '/\\'));
                    if(isset($existingPaths[$r])){ $skip++; continue; }
                    do { $tok = bin2hex(random_bytes(16)); } while(isset($s[$tok]));
                    $s[$tok] = ['path' => $r, 'entry' => '', 'created' => time(), 'expires' => 0, 'max_uses' => 0, 'uses' => 0, 'start_ts' => 0, 'pwd' => '', 'last_access' => 0, 'last_ip' => '', 'access_log' => []];
                    $existingPaths[$r] = true; $cnt++; $changed = true;
                }
                if($changed){ shares_save($s); write_htaccess(); }
                log_action('SHARE_BATCH_CREATE', 'Created: ' . $cnt . ', Skipped: ' . $skip, $u);
                $_SESSION['flash'] = ['type' => $cnt > 0 ? 'ok' : 'error', 'msg' => str_replace(['{n}', '{s}'], [$cnt, $skip], T('batch_share_done'))];
            } else {
                foreach($names as $raw){
                    $bn = basename((string)$raw);
                    if($bn === '' || $this->isDenied($bn)) continue;
                    $fp = $this->path . '/' . $bn;
                    $r = str_replace('\\', '/', ltrim(substr($fp, strlen(S_PATH)), '/\\'));
                    foreach($s as $k => $v){
                        if(!is_array($v) || !isset($v['path'])) continue;
                        if($v['path'] === $r || strpos($v['path'], $r . '/') === 0){ unset($s[$k]); $cnt++; $changed = true; }
                    }
                }
                if($changed){ shares_save($s); write_htaccess(); }
                log_action('SHARE_BATCH_DELETE', 'Removed: ' . $cnt, $u);
                $_SESSION['flash'] = ['type' => 'ok', 'msg' => str_replace('{n}', $cnt, T('batch_unshare_done'))];
            }
            $this->back();
        }

        if($sa === 'c_quick'){
            if($n === '' || $this->isDenied($n) || !file_exists($this->path . '/' . $n)) $this->flashBack('error', T('file_not_found'));
            do { $tok = bin2hex(random_bytes(16)); } while(isset($s[$tok]));
            $s[$tok] = ['path' => $rel, 'entry' => '', 'created' => time(), 'expires' => 0, 'max_uses' => 0, 'uses' => 0, 'start_ts' => 0, 'pwd' => '', 'last_access' => 0, 'last_ip' => '', 'access_log' => []];
            shares_save($s);
            write_htaccess();
            log_action('SHARE_QUICK', 'File: ' . $n . ' Token: ' . $tok, $u);
            $this->back('?quick=' . rawurlencode($tok) . '&open=1');
        }

        if($sa === 'c' || $sa === 'u'){
            $ot = (string)($_POST['otok'] ?? '');
            $nt = trim((string)($_POST['ntok'] ?? ''));
            $existing = ($sa === 'u' && isset($s[$ot]) && is_array($s[$ot])) ? $s[$ot] : null;
            if($sa === 'u' && !$existing) $this->flashBack('error', T('share_not_found'));
            if($n === '' || $this->isDenied($n) || !file_exists($this->path . '/' . $n)) $this->flashBack('error', T('file_not_found'));

            if($nt === ''){
                do { $nt = bin2hex(random_bytes(16)); } while(isset($s[$nt]));
            } elseif(!valid_share_token($nt)){
                $this->flashBack('error', T('token_invalid'));
            }
            if(($sa === 'c' || $nt !== $ot) && isset($s[$nt])){
                $this->flashBack('error', T('token_exists'));
            }

            $entryRaw = trim((string)($_POST['entry'] ?? ''));
            $entry = '';
            if($entryRaw !== ''){
                $entry = valid_entry_name($entryRaw);
                if($entry === false) $this->flashBack('error', T('entry_invalid'));
            }

            $expires = 0;
            $expMode = (string)($_POST['exp'] ?? '0');
            if($expMode === 'custom'){
                $v = max(0, intval($_POST['exp_custom'] ?? 0));
                $unit = (string)($_POST['exp_unit'] ?? 'days');
                $mult = ($unit === 'hours') ? 3600 : (($unit === 'mins') ? 60 : 86400);
                $expires = $v > 0 ? time() + $v * $mult : 0;
            } else {
                $v = intval($expMode);
                $expires = $v > 0 ? time() + $v : 0;
            }

            $maxMode = (string)($_POST['max'] ?? '0');
            if($maxMode === 'custom'){
                $max = max(0, intval($_POST['max_custom'] ?? 0));
            } else {
                $max = max(0, intval($maxMode));
            }

            $startTs = 0;
            $delayMode = (string)($_POST['delay'] ?? '0');
            if($delayMode === 'custom'){
                $vd = max(0, intval($_POST['delay_val'] ?? 0));
                $ud = (string)($_POST['delay_unit'] ?? 'mins');
                $sec = $vd * (($ud === 'days') ? 86400 : (($ud === 'hours') ? 3600 : 60));
                $startTs = $sec > 0 ? time() + $sec : 0;
            } elseif(intval($delayMode) > 0){
                $startTs = time() + intval($delayMode);
            }

            // Password: clear when requested, replace when non-empty, keep existing otherwise
            $oldPwd = (string)($existing['pwd'] ?? '');
            $pwdHash = $oldPwd;
            if(!empty($_POST['pwd_clear'])){
                $pwdHash = '';
            } else {
                $pwdRaw = (string)($_POST['pwd'] ?? '');
                if($pwdRaw !== '') $pwdHash = password_hash($pwdRaw, PASSWORD_DEFAULT);
            }

            $created = intval($existing['created'] ?? time());
            $uses = intval($existing['uses'] ?? 0);
            $lastAccess = intval($existing['last_access'] ?? 0);
            $lastIp = (string)($existing['last_ip'] ?? '');
            $accessLog = (isset($existing['access_log']) && is_array($existing['access_log'])) ? $existing['access_log'] : [];

            if($sa === 'u' && $ot !== '' && $ot !== $nt) unset($s[$ot]);
            $s[$nt] = [
                'path' => $rel,
                'entry' => $entry,
                'created' => $created,
                'expires' => $expires,
                'max_uses' => $max,
                'uses' => $uses,
                'start_ts' => $startTs,
                'pwd' => $pwdHash,
                'last_access' => $lastAccess,
                'last_ip' => $lastIp,
                'access_log' => array_values($accessLog),
            ];
            shares_save($s);
            write_htaccess();
            log_action($sa === 'c' ? 'SHARE_CREATE' : 'SHARE_UPDATE', 'File: ' . $n . ' Token: ' . $nt, $u);
            $this->back('?quick=' . rawurlencode($nt));
        }

        if($sa === 'd'){
            $ot = (string)($_POST['otok'] ?? '');
            if(isset($s[$ot])){
                unset($s[$ot]);
                shares_save($s);
                write_htaccess();
                log_action('SHARE_DELETE', 'Token: ' . $ot, $u);
            }
        }
        $this->back();
    }

    private function handleSettingAction(){
        global $u;
        $act = (string)($_POST['set_act'] ?? '');
        if($act === 'share_entry' || $act === 'save'){
            $c = cfg();
            $newEntry = isset($c['share_entry']) ? (string)$c['share_entry'] : default_share_entry();
            if(isset($_POST['entry'])){
                $raw = trim((string)$_POST['entry']);
                if($raw === ''){
                    do {
                        $newEntry = 's-' . substr(bin2hex(random_bytes(3)), 0, 5) . '.php';
                    } while(file_exists(ROOT . '/' . $newEntry) || strcasecmp($newEntry, S_NAME) === 0);
                } else {
                    $newEntry = valid_entry_name($raw);
                    if($newEntry === false) $this->flashBack('error', T('entry_invalid'));
                }
                $c['share_entry'] = $newEntry;
            }
            if(!empty($_POST['settings_form'])){
                if(isset($_POST['edit_max_mb'])){
                    $mb = intval($_POST['edit_max_mb']);
                    if($mb < 1) $mb = 1;
                    if($mb > 50) $mb = 50;
                    $c['edit_max'] = $mb * 1024 * 1024;
                }
                $c['editor_backup'] = !empty($_POST['editor_backup']);
                $sort = (string)($_POST['default_sort'] ?? 'name_asc');
                $allowed = ['name_asc', 'name_desc', 'time_desc', 'time_asc', 'size_desc', 'size_asc'];
                if(!in_array($sort, $allowed, true)) $sort = 'name_asc';
                $c['default_sort'] = $sort;
                if(isset($_POST['backup_max'])){
                    $c['backup_max'] = max(1, min(50, intval($_POST['backup_max'])));
                }
                if(isset($_POST['backup_retention_days'])){
                    $c['backup_retention_days'] = max(1, min(365, intval($_POST['backup_retention_days'])));
                }
                if(isset($_POST['backup_recycle_days'])){
                    $c['backup_recycle_days'] = max(1, min(365, intval($_POST['backup_recycle_days'])));
                }
                $c['backup_keep_latest'] = !empty($_POST['backup_keep_latest']);
            }
            cfg_save($c);
            write_htaccess();
            backup_gc();
            log_action('SETTINGS_UPDATE', 'Entry: ' . $newEntry . ' | EditMax: ' . intval($c['edit_max'] ?? 0) . ' | Backup: ' . (!empty($c['editor_backup']) ? 'on' : 'off') . ' | Sort: ' . ($c['default_sort'] ?? '') . ' | BackupMax: ' . backup_max_count() . ' | RetDays: ' . backup_retention_days() . ' | RecycleDays: ' . backup_recycle_days(), $u);
            $_SESSION['flash'] = ['type' => 'ok', 'msg' => T('settings_saved') . ': ' . $newEntry];
            $this->back();
        }
        $this->back();
    }

    // --- WebDAV Methods ---
    private function GET(){
        if(!file_exists($this->path)){ http_response_code(404); exit; }
        if(is_dir($this->path)){ $this->HTML(); exit; }
        if($this->isDenied(basename($this->path))){ http_response_code(403); exit; }
        $dl = isset($_GET['dl']);
        $raw = isset($_GET['raw']);
        log_action('FILE_ACCESS', 'File: ' . basename($this->path), $_SERVER['PHP_AUTH_USER'] ?? 'unknown');
        if($raw){
            $data = @file_get_contents($this->path);
            if($data === false){ http_response_code(500); exit; }
            $reqEnc = normalize_encoding($_GET['enc'] ?? '');
            $enc = $reqEnc !== '' ? $reqEnc : detect_encoding($data);
            $out = convert_to_utf8($data, $enc);
            if($out === false){
                http_response_code(500);
                header('Content-Type: text/plain; charset=utf-8');
                die('Encoding conversion unavailable');
            }
            header('Content-Type: text/plain; charset=utf-8');
            header('Cache-Control: no-store');
            header('X-Editor-Encoding: ' . $enc);
            header('Content-Length: ' . strlen($out));
            if(($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'HEAD') echo $out;
            exit;
        }
        if($dl) stream_file($this->path, ['download' => true, 'etag' => true]);
        $mime = mime_type($this->path);
        $escape = in_array($mime, ['text/html', 'application/xhtml+xml', 'application/xml', 'text/xml', 'image/svg+xml'], true);
        stream_file($this->path, ['download' => false, 'escape' => $escape, 'etag' => true]);
    }
    private function PUT(){
        global $u;
        if($this->isDenied(basename($this->path)) || $this->path === S_PATH){ http_response_code(403); exit; }
        if(is_dir($this->path)){ http_response_code(405); exit; }
        if(!is_dir(dirname($this->path))) @mkdir(dirname($this->path), 0755, true);
        $i = fopen('php://input', 'r');
        $o = @fopen($this->path, 'w');
        if($i && $o){
            stream_copy_to_stream($i, $o);
            fclose($i);
            fclose($o);
            log_action('WEBDAV_PUT', basename($this->path), $u);
            http_response_code(201);
        } else {
            if($i) fclose($i);
            http_response_code(500);
        }
    }
    private function DELETE(){
        global $u;
        if((file_exists($this->path) || is_link($this->path)) && $this->path !== S_PATH){
            $rel = str_replace('\\', '/', ltrim(substr($this->path, strlen(S_PATH)), '/\\'));
            if($this->safeDel($this->path)){
                backup_mark_deleted($rel);
                $this->cleanShare($this->path);
                log_action('WEBDAV_DELETE', $this->req, $u);
                http_response_code(204);
            } else http_response_code(500);
        } else http_response_code(403);
    }
    private function MKCOL(){
        global $u;
        if(file_exists($this->path)){ http_response_code(405); exit; }
        if(!is_dir(dirname($this->path))) @mkdir(dirname($this->path), 0755, true);
        if(@mkdir($this->path, 0755, true)){ log_action('WEBDAV_MKCOL', $this->req, $u); http_response_code(201); }
        else http_response_code(409);
    }
    private function PROP(){
        if(!file_exists($this->path)){ http_response_code(404); exit; }
        header('HTTP/1.1 207 Multi-Status');
        header('Content-Type: application/xml; charset="utf-8"');
        $depth = $_SERVER['HTTP_DEPTH'] ?? '1';
        if($depth === 'infinity'){ http_response_code(403); exit; }
        echo '<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">';
        $items = [$this->path];
        if($depth !== '0' && is_dir($this->path)){
            $g = @glob($this->path . '/*');
            if(is_array($g)) $items = array_merge($items, $g);
        }
        foreach($items as $f){
            if(!file_exists($f) || $this->isDenied(basename($f))) continue;
            $rel = str_replace('\\', '/', substr($f, strlen(S_PATH)));
            $href = rtrim($this->davBase, '/') . ($rel === '' ? '/' : str_replace('%2F', '/', rawurlencode($rel)));
            if(is_dir($f) && substr($href, -1) !== '/') $href .= '/';
            echo '<D:response><D:href>' . htmlspecialchars($href, ENT_XML1) . '</D:href><D:propstat><D:prop>';
            echo '<D:displayname>' . htmlspecialchars(basename($f), ENT_XML1) . '</D:displayname>';
            echo '<D:getlastmodified>' . gmdate('D, d M Y H:i:s T', filemtime($f)) . '</D:getlastmodified>';
            echo '<D:getetag>"' . (is_dir($f) ? '' : md5_file($f)) . '"</D:getetag>';
            echo '<D:creationdate>' . gmdate('Y-m-d\\TH:i:s\\Z', filectime($f)) . '</D:creationdate>';
            if(is_dir($f)){
                echo '<D:resourcetype><D:collection/></D:resourcetype><D:getcontentlength/>';
            } else {
                echo '<D:resourcetype/><D:getcontentlength>' . filesize($f) . '</D:getcontentlength><D:getcontenttype>' . mime_type($f) . '</D:getcontenttype>';
            }
            echo '<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry><D:lockentry><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>';
            echo '<D:lockdiscovery/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>';
        }
        echo '</D:multistatus>';
    }
    private function COPY(){ $this->copyMove(false); }
    private function MOVE(){ $this->copyMove(true); }
    private function copyMove($mv){
        global $u;
        $d = $_SERVER['HTTP_DESTINATION'] ?? '';
        if($d === ''){ http_response_code(400); exit; }
        $dp = rawurldecode((string)parse_url($d, PHP_URL_PATH));
        $rd = $this->stripDavBase($dp);
        if($rd === null){ http_response_code(502); exit; }
        $parts = array_filter(explode('/', trim($rd, '/')), function($p){ return $p !== '' && $p !== '.' && $p !== '..' && !$this->isDenied($p); });
        $dst = S_PATH . '/' . implode('/', $parts);
        if($this->isDenied(basename($dst)) || $dst === S_PATH || $this->path === S_PATH){ http_response_code(403); exit; }
        if($mv && is_dir($this->path) && strpos($dst, $this->path . '/') === 0){ http_response_code(403); exit; }
        if(!is_dir(dirname($dst))) @mkdir(dirname($dst), 0755, true);
        if(file_exists($dst)){
            if(($_SERVER['HTTP_OVERWRITE'] ?? 'T') === 'F'){ http_response_code(412); exit; }
            $this->safeDel($dst);
        }
        if($mv){
            if(!@rename($this->path, $dst)){
                if($this->safeCopy($this->path, $dst)){ $this->safeDel($this->path); }
                else { http_response_code(500); exit; }
            }
            $oldRel = str_replace('\\', '/', ltrim(substr($this->path, strlen(S_PATH)), '/\\'));
            $newRel = str_replace('\\', '/', ltrim(substr($dst, strlen(S_PATH)), '/\\'));
            backup_update_paths($oldRel, $newRel);
            $this->cleanShare($this->path);
            log_action('WEBDAV_MOVE', $this->req . '->' . $rd, $u);
            http_response_code(201);
        } else {
            if($this->safeCopy($this->path, $dst)){ log_action('WEBDAV_COPY', $this->req . '->' . $rd, $u); http_response_code(201); }
            else http_response_code(500);
        }
    }
    private function LOCK(){
        header('Content-Type: application/xml; charset="utf-8"');
        $lock = $this->path . '.lock';
        if(file_exists($lock)){
            $time = @file_get_contents($lock);
            if($time && time() - intval($time) < 3600){ http_response_code(423); exit; }
        }
        @file_put_contents($lock, time());
        http_response_code(200);
        echo '<?xml version="1.0" encoding="utf-8"?><D:prop xmlns:D="DAV:"><D:lockdiscovery/></D:prop>';
    }
    private function UNLOCK(){
        @unlink($this->path . '.lock');
        http_response_code(204);
    }
    private function HEAD(){
        if(!file_exists($this->path)){ http_response_code(404); exit; }
        if($this->isDenied(basename($this->path))){ http_response_code(403); exit; }
        if(is_dir($this->path)){ header('Content-Type: text/html; charset=utf-8'); exit; }
        $size = filesize($this->path);
        header('Content-Type: ' . mime_type($this->path));
        header('Accept-Ranges: bytes');
        header('ETag: "' . md5_file($this->path) . '"');
        $range = parse_range($size);
        if($range === false){
            http_response_code(416);
            header('Content-Range: bytes */' . $size);
            exit;
        }
        if($range !== null){
            http_response_code(206);
            header('Content-Range: bytes ' . $range[0] . '-' . $range[1] . '/' . $size);
            header('Content-Length: ' . ($range[1] - $range[0] + 1));
        } else {
            header('Content-Length: ' . $size);
        }
        exit;
    }
    private function size($b){
        $u = ['B', 'KB', 'MB', 'GB'];
        $i = 0;
        while($b >= 1024 && $i < 3){ $b /= 1024; $i++; }
        return round($b, 2) . ' ' . $u[$i];
    }

    private function HTML(){
        global $csrf, $lang, $L;
        backup_gc_if_due();
        $l = @scandir($this->path);
        if($l === false) $l = [];
        $sortKey = default_sort_key();
        $__path = $this->path;
        usort($l, function($a, $b) use ($__path, $sortKey){
            $pa = $__path . '/' . $a;
            $pb = $__path . '/' . $b;
            $ad = is_dir($pa);
            $bd = is_dir($pb);
            if($ad !== $bd) return $ad ? -1 : 1;
            if($sortKey === 'name_desc') return strcasecmp($b, $a);
            if($sortKey === 'time_desc' || $sortKey === 'time_asc'){
                $ta = @filemtime($pa); $tb = @filemtime($pb);
                $cmp = ($sortKey === 'time_desc') ? ($tb <=> $ta) : ($ta <=> $tb);
                return $cmp !== 0 ? $cmp : strcasecmp($a, $b);
            }
            if($sortKey === 'size_desc' || $sortKey === 'size_asc'){
                $sa = $ad ? 0 : @filesize($pa); $sb = $bd ? 0 : @filesize($pb);
                $cmp = ($sortKey === 'size_desc') ? ($sb <=> $sa) : ($sa <=> $sb);
                return $cmp !== 0 ? $cmp : strcasecmp($a, $b);
            }
            return strcasecmp($a, $b);
        });

        $sh = shares_load();
        $sm = [];
        foreach($sh as $k => $v){
            if(is_array($v) && isset($v['path'])) $sm[$v['path']] = $k;
        }
        $sharePayload = function($token, $rec){
            return [
                'token' => (string)$token,
                'expires' => intval($rec['expires'] ?? 0),
                'max_uses' => intval($rec['max_uses'] ?? 0),
                'uses' => intval($rec['uses'] ?? 0),
                'start_ts' => intval($rec['start_ts'] ?? 0),
                'entry' => (string)($rec['entry'] ?? ''),
                'hasPwd' => !empty($rec['pwd']),
                'created' => intval($rec['created'] ?? 0),
                'last_access' => intval($rec['last_access'] ?? 0),
                'last_ip' => (string)($rec['last_ip'] ?? ''),
                'access_log' => (isset($rec['access_log']) && is_array($rec['access_log'])) ? array_values($rec['access_log']) : [],
            ];
        };

        $quickS = (isset($_GET['quick']) && is_string($_GET['quick'])) ? $_GET['quick'] : '';
        $quickOpen = isset($_GET['open']);
        $quickLink = '';
        $quickShare = null;
        if($quickS !== '' && valid_share_token($quickS) && isset($sh[$quickS]) && is_array($sh[$quickS])){
            $qs = $sh[$quickS];
            $quickLink = share_link($quickS, (string)($qs['entry'] ?? ''));
            $qPath = str_replace('\\', '/', (string)($qs['path'] ?? ''));
            $qDir = dirname($qPath);
            $qDir = ($qDir === '.' || $qDir === '/' || $qDir === '') ? '/' : '/' . trim($qDir, '/');
            if(rtrim($qDir, '/') === rtrim($this->req, '/')){
                $quickShare = array_merge(['name' => basename($qPath)], $sharePayload($quickS, $qs));
            }
        }
        $flash = $_SESSION['flash'] ?? null;
        unset($_SESSION['flash']);

        $chkSt = function($shr){
            if(!$shr) return 0;
            if(intval($shr['expires'] ?? 0) > 0 && time() > intval($shr['expires'])) return 2;
            if(intval($shr['max_uses'] ?? 0) > 0 && intval($shr['uses'] ?? 0) >= intval($shr['max_uses'])) return 2;
            if(!empty($shr['start_ts']) && intval($shr['start_ts']) > time()) return 3;
            return 1;
        };

        $I = [
            'f' => '<svg class="i" viewBox="0 0 24 24"><path fill="currentColor" d="M14 2H6c-1.1 0-2 .9-2 2v16c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V8l-6-6z"/></svg>',
            'd' => '<svg class="i" viewBox="0 0 24 24" style="color:#facc15"><path fill="currentColor" d="M10 4H4c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2h-8l-2-2z"/></svg>',
            'dl' => '<svg viewBox="0 0 24 24"><path fill="currentColor" d="M19 9h-4V3H9v6H5l7 7 7-7zM5 18v2h14v-2H5z"/></svg>',
            'sh' => '<svg viewBox="0 0 24 24"><path fill="currentColor" d="M18 16.08c-.76 0-1.44.3-1.96.77L8.91 12.7c.05-.23.09-.46.09-.7s-.04-.47-.09-.7l7.05-4.11c.54.5 1.25.81 2.04.81 1.66 0 3-1.34 3-3s-1.34-3-3-3-3 1.34-3 3c0 .24.04.47.09.7L8.04 9.81C7.5 9.31 6.79 9 6 9c-1.66 0-3 1.34-3 3s1.34 3 3 3c.79 0 1.5-.31 2.04-.81l7.12 4.16c-.05.21-.08.43-.08.65 0 1.61 1.31 2.92 2.92 2.92 1.61 0 2.92-1.31 2.92-2.92s-1.31-2.92-2.92-2.92z"/></svg>',
            'ed' => '<svg viewBox="0 0 24 24"><path fill="currentColor" d="M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zM20.71 7.04c.39-.39.39-1.02 0-1.41l-2.34-2.34c-.39-.39-1.02-.39-1.41 0l-1.83 1.83 3.75 3.75 1.83-1.83z"/></svg>',
            'code' => '<svg viewBox="0 0 24 24"><path fill="currentColor" d="M9.4 16.6L4.8 12l4.6-4.6L8 6l-6 6 6 6 1.4-1.4zm5.2 0l4.6-4.6-4.6-4.6L16 6l6 6-6 6-1.4-1.4z"/></svg>',
            'cp' => '<svg viewBox="0 0 24 24"><path fill="currentColor" d="M16 1H4c-1.1 0-2 .9-2 2v14h2V3h12V1zm3 4H8c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h11c1.1 0 2-.9 2-2V7c0-1.1-.9-2-2-2zm0 16H8V7h11v14z"/></svg>',
            'mv' => '<svg viewBox="0 0 24 24"><path fill="currentColor" d="M10 9h4V6h3l-5-5-5 5h3v3zm-1 1H6V7l-5 5 5 5v-3h3v-4zm14 2l-5-5v3h-3v4h3v3l5-5zm-9 3h-4v3H7l5 5 5-5h-3v-3z"/></svg>',
            'rm' => '<svg viewBox="0 0 24 24"><path fill="currentColor" d="M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z"/></svg>',
            'log' => '<svg viewBox="0 0 24 24"><path fill="currentColor" d="M19 3H5c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h14c1.1 0 2-.9 2-2V5c0-1.1-.9-2-2-2zm-5 14H7v-2h7v2zm3-4H7v-2h10v2zm0-4H7V7h10v2z"/></svg>',
            'gear' => '<svg viewBox="0 0 24 24"><path fill="currentColor" d="M19.14 12.94c.04-.31.06-.63.06-.94s-.02-.63-.06-.94l2.03-1.58a.5.5 0 0 0 .12-.64l-1.92-3.32a.5.5 0 0 0-.6-.22l-2.39.96a7.03 7.03 0 0 0-1.63-.94l-.36-2.54a.5.5 0 0 0-.5-.42h-3.84a.5.5 0 0 0-.5.42l-.36 2.54c-.58.23-1.13.54-1.63.94l-2.39-.96a.5.5 0 0 0-.6.22L2.71 8.84a.5.5 0 0 0 .12.64l2.03 1.58c-.04.31-.06.63-.06.94s.02.63.06.94l-2.03 1.58a.5.5 0 0 0-.12.64l1.92 3.32c.13.22.39.31.6.22l2.39-.96c.5.4 1.05.72 1.63.94l.36 2.54c.04.24.25.42.5.42h3.84c.25 0 .46-.18.5-.42l.36-2.54c.58-.23 1.13-.54 1.63-.94l2.39.96c.22.09.48 0 .6-.22l1.92-3.32a.5.5 0 0 0-.12-.64l-2.03-1.58zM12 15.5A3.5 3.5 0 1 1 12 8.5a3.5 3.5 0 0 1 0 7z"/></svg>',
            'bk' => '<svg viewBox="0 0 24 24"><path fill="currentColor" d="M13 3a9 9 0 0 0-9 9H1l3.89 3.89.07.14L9 12H6c0-3.87 3.13-7 7-7s7 3.13 7 7-3.13 7-7 7c-1.93 0-3.68-.79-4.94-2.06l-1.42 1.42A8.954 8.954 0 0 0 13 21a9 9 0 0 0 0-18zm-1 5v5l4.28 2.54.72-1.21-3.5-2.08V8H12z"/></svg>',
            'unsh' => '<svg viewBox="0 0 24 24"><path fill="currentColor" d="M17 7h-4v1.9h4c1.71 0 3.1 1.39 3.1 3.1 0 1.43-.98 2.63-2.31 2.98l1.46 1.46C20.88 15.61 22 13.95 22 12c0-2.76-2.24-5-5-5zm-1 4h-2.19l2 2H16v-2zM2 4.27l3.11 3.11A4.991 4.991 0 0 0 2 12c0 2.76 2.24 5 5 5h4v-1.9H7c-1.71 0-3.1-1.39-3.1-3.1 0-1.59 1.21-2.9 2.76-3.07L8.73 11H8v2h2.73L13 15.27V17h1.73l4.01 4L20 19.74 3.27 3 2 4.27z"/></svg>',
        ];

        $dk = (($_COOKIE['dk'] ?? '') === 'dark') ? 'dark' : '';
        $htmlLang = ['cn' => 'zh-CN', 'en' => 'en', 'de' => 'de'][$lang] ?? 'zh-CN';
        $globalEntry = default_share_entry();
        $reqParts = array_filter(explode('/', trim($this->req, '/')), function($p){ return $p !== ''; });
        $dirUrl = $this->uri . ($reqParts ? '/' . implode('/', array_map('rawurlencode', $reqParts)) : '');
        $parentParts = $reqParts;
        array_pop($parentParts);
        $parentLink = $this->uri . ($parentParts ? '/' . implode('/', array_map('rawurlencode', $parentParts)) : '/');
        $jsCfg = [
            'csrf' => $csrf,
            'cur' => $this->req,
            'base' => BASE,
            'sname' => S_NAME,
            'entry' => $globalEntry,
            'dirUrl' => $dirUrl,
            'editMax' => edit_max_bytes(),
            'chunkBytes' => editor_chunk_bytes(),
            'quickToken' => $quickS,
            'quickLink' => $quickLink,
            'quickShare' => $quickShare,
            'quickOpen' => $quickOpen,
            'tokens' => array_map('strval', array_keys($sh)),
            'flash' => ($flash && !empty($flash['msg'])) ? $flash : null,
        ];
        $jsonFlags = JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP | JSON_HEX_QUOT | (defined('JSON_INVALID_UTF8_SUBSTITUTE') ? JSON_INVALID_UTF8_SUBSTITUTE : 0);
        ?><!DOCTYPE html><html lang="<?=$htmlLang?>"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>EasyWebDAV</title>
        <link rel="icon" type="image/svg+xml" href="data:image/svg+xml;charset=utf-8,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64' width='64' height='64'%3E%3Cdefs%3E%3ClinearGradient id='a' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0%25' stop-color='%2364B5F6'/%3E%3Cstop offset='100%25' stop-color='%232196F3'/%3E%3C/linearGradient%3E%3C/defs%3E%3Cpath fill='url(%23a)' d='M18 46h28c7 0 12-5.5 12-12 0-6-4.3-10.8-10.2-11.7C45.5 15 39.3 11 32 11s-13.5 4-15.8 11.3C10.3 23.2 6 28 6 34c0 6.5 5 12 12 12z'/%3E%3C/svg%3E">
        <style>
        :root{--bg-g:linear-gradient(135deg, #e0f7fa 0%, #fce4ec 100%);--bg:rgba(255,255,255,0.94);--tx:#263238;--bd:#cfd8dc;--hv:#f5f7fa;--p:#5c6bc0;--pd:#3949ab;--ac:#26a69a;--er:#ef5350;--wa:#fb8c00;--sh:0 12px 32px -8px rgba(0,0,0,0.08);}
        .dark{--bg-g:linear-gradient(135deg, #1a1c29 0%, #25273c 100%);--bg:rgba(30,32,42,0.96);--tx:#b0b8c4;--bd:#374151;--hv:#262a36;--p:#818cf8;--pd:#6366f1;--ac:#4ade80;--er:#f87171;--wa:#fbbf24;--sh:0 12px 32px -8px rgba(0,0,0,0.4);}
        body{margin:0;font-family:'Segoe UI',system-ui,-apple-system,BlinkMacSystemFont,Roboto,'Helvetica Neue',Arial,sans-serif;background:var(--bg-g);color:var(--tx);min-height:100vh;background-attachment:fixed;display:flex;justify-content:center;align-items:start;padding-top:30px;box-sizing:border-box;line-height:1.6}
        .box{width:96%;max-width:1120px;min-height:85vh;background:var(--bg);border-radius:20px;box-shadow:var(--sh);border:1px solid var(--bd);display:flex;flex-direction:column;overflow:hidden;backdrop-filter:blur(20px);transition:all 0.3s cubic-bezier(0.4,0,0.2,1)}
        header{padding:12px 20px;border-bottom:1px solid var(--bd);display:flex;justify-content:space-between;align-items:center;background:rgba(255,255,255,0.4);flex-shrink:0;backdrop-filter:blur(12px)}
        .dark header{background:rgba(30,32,42,0.4)}
        .nav-input{background:transparent;border:1px solid transparent;color:var(--tx);font-size:15px;font-weight:500;width:300px;padding:6px 10px;border-radius:6px;transition:all 0.2s}
        .nav-input:hover{border-color:var(--bd);background:rgba(0,0,0,0.03)}
        .nav-input:focus{border-color:var(--p);background:var(--bg);outline:none;box-shadow:0 0 0 2px rgba(92,107,192,0.1)}
        .bar{padding:10px 20px;background:var(--hv);border-bottom:1px solid var(--bd);display:flex;gap:10px;align-items:center;flex-wrap:wrap;flex-shrink:0}
        .btn{padding:8px 14px;border:2px solid var(--bd);background:#fff;border-radius:8px;cursor:pointer;font-size:14px;color:var(--tx);text-decoration:none;display:inline-flex;align-items:center;gap:6px;transition:all 0.2s ease;font-weight:600;box-shadow:0 2px 4px rgba(0,0,0,0.04);line-height:1.4}
        .dark .btn{background:#2c303f}
        .btn:hover{border-color:var(--p);color:var(--p);transform:translateY(-1px);box-shadow:0 4px 12px rgba(0,0,0,0.1)}
        .btn:disabled{opacity:.55;cursor:not-allowed;transform:none;box-shadow:none}
        .bp{background:var(--p);color:#fff;border:none}
        .bp:hover{background:var(--pd);color:#fff;transform:translateY(-1px);box-shadow:0 4px 14px rgba(92,107,192,0.3)}
        .bd{color:var(--er);border-color:transparent}
        .bd:hover{background:var(--er);color:#fff}
        .btn-group{display:flex;align-items:center;box-shadow:0 2px 4px rgba(0,0,0,0.04);border-radius:8px;overflow:hidden}
        .btn-group .btn{border-radius:0;margin:0;box-shadow:none;border-right:1px solid rgba(255,255,255,0.2)}
        .btn-group .btn:first-child{border-top-left-radius:8px;border-bottom-left-radius:8px}
        .btn-group .btn:last-child{border-top-right-radius:8px;border-bottom-right-radius:8px;border-right:none}
        .main{flex:1;overflow-x:auto;display:flex;flex-direction:column}
        table{width:100%;border-collapse:collapse;min-width:680px}
        th{text-align:left;padding:14px 20px;color:var(--pd);font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.8px;border-bottom:2px solid var(--bd);background:rgba(92,107,192,0.08);position:sticky;top:0;z-index:10}
        td{padding:12px 20px;border-bottom:1px solid var(--bd);font-size:14px;vertical-align:middle;transition:background 0.2s}
        tr:hover td{background:var(--hv)}
        .lnk{text-decoration:none;color:var(--tx);display:flex;align-items:center;gap:10px;font-weight:500;transition:all 0.2s}
        .lnk:hover{color:var(--p)}
        .i{width:20px;height:20px;color:#78909c}
        .acts{display:flex;gap:6px;justify-content:flex-end}
        .ab{padding:6px;border:none;background:0 0;cursor:pointer;color:#78909c;border-radius:8px;display:flex;transition:all 0.2s}
        .ab:hover{background:#e8eaf6;color:var(--p);transform:translateY(-1px)}
        .dark .ab:hover{background:rgba(121,134,203,0.2)}
        .ab svg{width:16px;height:16px}
        .ab.del:hover{background:#ffebee;color:var(--er)}
        .mod{display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.25);z-index:99;justify-content:center;align-items:center;backdrop-filter:blur(8px);animation:fadeIn 0.3s ease}
        @keyframes fadeIn{from{opacity:0}to{opacity:1}}
        .mb{background:#fff;padding:24px;border-radius:24px;width:92%;max-width:800px;box-shadow:0 32px 64px -16px rgba(0,0,0,0.2);border:1px solid var(--bd);animation:slideUp 0.3s ease}
        .mb.sm{max-width:460px}
        @keyframes slideUp{from{transform:translateY(20px);opacity:0}to{transform:translateY(0);opacity:1}}
        .dark .mb{background:#2c303f}
        .ft{padding:16px;text-align:center;font-size:13px;color:#78909c;background:var(--hv);border-top:1px solid var(--bd);display:flex;flex-direction:row;justify-content:center;align-items:center;gap:8px;flex-shrink:0}
        .gh-lnk{display:inline-flex;align-items:center;justify-content:center;color:#78909c;transition:all 0.2s;text-decoration:none}
        .gh-lnk:hover{color:var(--p);transform:scale(1.1)}
        .gh-lnk svg{fill:currentColor}
        .tg{background:0 0;border:none;cursor:pointer;padding:8px;border-radius:50%;color:var(--tx);transition:all 0.2s}
        .tg:hover{background:rgba(0,0,0,0.08)}
        .float-icon{animation:flt 3s ease-in-out infinite,shn 4s ease-in-out infinite;display:block}
        @keyframes flt{0%,100%{transform:translateY(0)}50%{transform:translateY(-6px)}}
        @keyframes shn{0%,100%{filter:drop-shadow(0 0 3px rgba(253,184,19,0.5))}50%{filter:drop-shadow(0 0 12px rgba(253,184,19,0.9))}}
        @media(max-width:768px){body{padding:0;display:block}.box{margin:0;width:100%;max-width:none;border:none;border-radius:0;min-height:100vh}.hm{display:none}.mb{padding:24px;width:95%}.nav-input{width:160px;font-size:13px}.col-2{grid-template-columns:1fr!important}.ed-box{width:100%!important;height:92vh!important;border-radius:14px 14px 0 0}.ed-head{padding:10px 12px!important}.ed-title span:first-child{max-width:150px!important}}
        .form-group{margin-bottom:12px}
        .form-label{display:block;margin-bottom:6px;font-size:12px;color:var(--pd);font-weight:600}
        .form-input,.form-select{width:100%;padding:8px 12px;border:2px solid var(--bd);border-radius:8px;background:rgba(255,255,255,0.8);color:var(--tx);font-size:14px;transition:all 0.2s;box-sizing:border-box;line-height:1.4}
        .dark .form-input,.dark .form-select{background:rgba(40,40,50,0.8)}
        .form-input:focus,.form-select:focus{outline:none;border-color:var(--p);box-shadow:0 0 0 4px rgba(92,107,192,0.15)}
        .form-input:disabled{opacity:.55}
        .form-row{display:flex;gap:8px;align-items:center;margin-top:4px}
        .form-row .form-input{flex:1;min-width:0}
        .form-hint{font-size:12px;color:#78909c;margin-top:5px;line-height:1.5;word-break:break-word}
        .form-hint code{background:rgba(92,107,192,0.1);padding:1px 5px;border-radius:4px;word-break:break-all}
        .custom-options{display:none;margin-top:8px;padding:12px;background:rgba(0,0,0,0.04);border-radius:8px;animation:fadeIn 0.3s ease}
        .dark .custom-options{background:rgba(255,255,255,0.06)}
        .col-2{display:grid;grid-template-columns:repeat(2, 1fr);gap:16px}
        /* Share settings modal: compact, link on its own row, fields in parallel */
        .mb.sh-modal{max-width:860px;box-sizing:border-box;padding:20px 24px;max-height:92vh;overflow-y:auto}
        .sh-modal #mt{margin:0 0 10px;font-size:18px}
        .sh-link{background:rgba(92,107,192,0.06);border:1px solid var(--bd);border-radius:10px;padding:9px 12px;margin-bottom:8px}
        .dark .sh-link{background:rgba(255,255,255,0.05)}
        .sh-link .form-label{margin-bottom:4px}
        .sh-link-head{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px}
        .sh-link-head .form-label{margin-bottom:0}
        .sh-link-acts{display:flex;align-items:center;gap:6px;font-size:12px}
        .sh-mini{background:none;border:none;padding:0;color:var(--p);font-size:12px;cursor:pointer;font-weight:600}
        .sh-mini:hover{text-decoration:underline}
        .sh-sep{color:var(--bd)}
        .sh-link .form-row{gap:8px;margin-top:0}
        .sh-link .form-input{background:var(--bg);font-size:13px;padding:8px 10px;font-family:ui-monospace,SFMono-Regular,Consolas,Menlo,monospace}
        .sh-link .btn{padding:8px 14px;font-size:13px;white-space:nowrap;flex-shrink:0}
        .sh-meta{display:flex;flex-wrap:wrap;gap:6px 8px;margin-bottom:12px}
        .sh-chip{display:inline-flex;align-items:center;gap:4px;padding:3px 9px;border-radius:999px;font-size:12px;line-height:1.5;background:rgba(92,107,192,0.08);color:var(--tx);border:1px solid var(--bd)}
        .sh-chip b{font-weight:600;color:var(--pd)}
        .dark .sh-chip b{color:var(--p)}
        .sh-chip.warn{color:var(--wa);border-color:rgba(251,140,0,.35);background:rgba(251,140,0,.08)}
        .sh-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px 14px;align-items:start}
        .sh-grid .form-group{margin-bottom:0;min-width:0}
        .sh-grid .form-label{margin-bottom:5px}
        .sh-grid .form-input,.sh-grid .form-select{padding:7px 10px;font-size:13px}
        .sh-grid .custom-options{padding:8px;margin-top:6px}
        .sh-grid .custom-options .form-input,.sh-grid .custom-options .form-select{padding:6px 8px;font-size:12px}
        .sh-grid .custom-options .form-select{width:100px!important;flex-shrink:0}
        .pwd-wrap{position:relative;display:flex;align-items:center}
        .pwd-wrap .form-input{flex:1;min-width:0;padding-right:44px!important}
        .pwd-eye{position:absolute;right:5px;top:50%;transform:translateY(-50%);border:none;background:transparent;color:var(--p);font-size:11px;cursor:pointer;padding:3px 5px;font-weight:600}
        .pwd-eye:disabled{opacity:.35;cursor:not-allowed}
        .sh-msg{font-size:11px;margin-top:3px;line-height:1.3;color:var(--er);display:none}
        .sh-log{margin-top:10px;font-size:12px;border:1px solid var(--bd);border-radius:8px;padding:0 10px;background:rgba(0,0,0,0.02)}
        .dark .sh-log{background:rgba(255,255,255,0.03)}
        .sh-log summary{cursor:pointer;padding:7px 0;font-weight:600;color:var(--pd);outline:none;font-size:12px}
        .dark .sh-log summary{color:var(--p)}
        .sh-log-list{max-height:118px;overflow-y:auto;padding:0 0 8px;font-size:12px;line-height:1.7;color:#78909c}
        .sh-log-item{display:flex;justify-content:space-between;gap:10px;border-top:1px dashed var(--bd);padding:3px 0}
        .sh-pwd-row{display:flex;align-items:center;justify-content:space-between;gap:4px 8px;flex-wrap:wrap;margin-top:4px;min-height:16px}
        .sh-pwd-row .form-hint{margin-top:0;font-size:11px;line-height:1.35}
        .sh-clear{display:none;align-items:center;gap:4px;font-size:11px;color:var(--er);cursor:pointer;white-space:nowrap;margin-top:0}
        .sh-clear input{margin:0;accent-color:var(--er)}
        .sh-del{padding:6px 10px;font-size:13px;border-color:transparent;background:transparent}
        .sh-modal-actions{margin-top:14px;display:flex;justify-content:flex-end;align-items:center;gap:10px}
        .sh-modal .sh-modal-actions{position:sticky;bottom:0;padding:10px 0 2px;background:#fff;z-index:2}
        .dark .sh-modal .sh-modal-actions{background:#2c303f}
        @media(max-width:820px){.sh-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
        @media(max-width:560px){.sh-grid{grid-template-columns:1fr;gap:9px}.mb.sh-modal{padding:16px;width:96%;max-height:94vh}.sh-meta{margin-bottom:10px}}
        .toast{position:fixed;bottom:24px;right:24px;background:var(--p);color:#fff;padding:16px 24px;border-radius:12px;box-shadow:0 8px 24px rgba(0,0,0,0.2);display:flex;align-items:center;gap:12px;animation:slideIn 0.3s ease;z-index:200;max-width:400px;word-break:break-word}
        .toast.err{background:var(--er)}
        @keyframes slideIn{from{transform:translateX(100%);opacity:0}to{transform:translateX(0);opacity:1}}
        .toast-close{background:none;border:none;color:#fff;cursor:pointer;font-size:20px;line-height:1;padding:4px;opacity:0.8}
        .toast-close:hover{opacity:1}
        .badge{font-size:10px;padding:3px 8px;border-radius:5px;font-weight:600;margin-left:8px;display:inline-block}
        .badge.ok{color:var(--ac);background:rgba(38,166,154,.12)}
        .badge.exp{color:var(--er);background:rgba(239,83,80,.12)}
        .badge.wait{color:var(--wa);background:rgba(251,140,0,.12)}
        .chk{width:16px;height:16px;cursor:pointer;accent-color:var(--p)}
        .batch-bar{display:none;align-items:center;gap:12px;margin-left:auto;font-size:13px;background:var(--hv);padding:4px 12px;border-radius:8px;border:1px solid var(--bd)}
        .drop-overlay{position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(92,107,192,0.9);z-index:999;display:none;justify-content:center;align-items:center;flex-direction:column;color:#fff;font-size:24px;font-weight:bold;backdrop-filter:blur(5px)}
        .drop-active .drop-overlay{display:flex}
        .emp-msg{text-align:center;padding:60px 20px;color:#78909c;font-style:italic;font-size:16px;border-bottom:none;height:300px;vertical-align:middle}
        /* Editor */
        .mb.ed-box{padding:0;max-width:1040px;width:94%;height:84vh;display:flex;flex-direction:column;overflow:hidden}
        .ed-head{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:14px 18px;border-bottom:1px solid var(--bd);flex-wrap:wrap;flex-shrink:0}
        .ed-title{font-weight:700;display:flex;align-items:center;gap:10px;min-width:0}
        .ed-title span:first-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:360px}
        .ed-meta{font-size:12px;color:#78909c;font-weight:400;white-space:nowrap}
        .ed-tools{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
        .ed-status{font-size:12px;color:#78909c;margin-right:4px;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
        .ed-wrap{flex:1;display:flex;min-height:0;background:#fbfcfe;font-family:ui-monospace,SFMono-Regular,Consolas,'Liberation Mono',Menlo,monospace;font-size:13px;line-height:1.55}
        .dark .ed-wrap{background:#22252f}
        .ed-lines{margin:0;padding:12px 8px 12px 14px;text-align:right;color:#90a4ae;user-select:none;overflow:hidden;background:rgba(92,107,192,0.05);border-right:1px solid var(--bd);min-width:46px;white-space:pre;box-sizing:border-box;flex-shrink:0}
        .ed-area{flex:1;border:none;outline:none;resize:none;padding:12px 14px;background:transparent;color:var(--tx);font:inherit;line-height:inherit;white-space:pre;overflow:auto;tab-size:4;box-sizing:border-box;min-width:0}
        .ed-bar{display:flex;align-items:center;gap:8px;padding:8px 18px;border-bottom:1px solid var(--bd);flex-wrap:wrap;flex-shrink:0;background:rgba(92,107,192,0.03)}
        .ed-bar label{font-size:12px;color:#78909c;display:inline-flex;align-items:center;gap:4px}
        .ed-bar .form-select{width:auto;padding:4px 8px;font-size:12px;border-width:1px;border-radius:6px}
        .ed-btn{padding:4px 10px;font-size:12px;border-width:1px;border-radius:6px;box-shadow:none}
        .ed-count{margin-left:auto;font-size:12px;color:#78909c;white-space:nowrap}
        .ed-find{display:none;align-items:center;gap:6px;padding:8px 18px;border-bottom:1px solid var(--bd);flex-wrap:wrap;flex-shrink:0;background:var(--hv)}
        .ed-find .form-input{padding:5px 8px;font-size:12px;border-width:1px;flex:1;min-width:120px}
        .ed-find label{font-size:12px;color:#78909c;display:inline-flex;align-items:center;gap:4px;white-space:nowrap}
        .ed-find-info{font-size:12px;color:#78909c;white-space:nowrap;min-width:54px}
        .qr-box{max-width:360px;text-align:center}
        .qr-box h3{margin:0 0 6px}
        .qr-img{display:flex;justify-content:center;margin:10px 0;padding:10px;background:#fff;border-radius:12px;border:1px solid var(--bd)}
        .qr-img svg{width:210px;height:210px;display:block}
        .qr-link{font-size:12px;color:#78909c;word-break:break-all;margin-bottom:12px;line-height:1.5}
        .qr-acts{display:flex;gap:8px;justify-content:center;flex-wrap:wrap}
        .mb.set-modal{max-width:620px;box-sizing:border-box;max-height:92vh;overflow-y:auto;padding:20px 24px}
        .set-grid{display:grid;grid-template-columns:1fr 1fr;gap:10px 14px;align-items:start}
        .set-grid .form-group{margin-bottom:0}
        .set-grid .form-input,.set-grid .form-select{padding:7px 10px;font-size:13px}
        .set-check{display:flex;align-items:center;gap:7px;font-size:13px;cursor:pointer;margin-top:6px}
        .set-check input{width:15px;height:15px;accent-color:var(--p);margin:0}
        .mb.bk-modal{max-width:720px;width:94%;box-sizing:border-box;max-height:88vh;display:flex;flex-direction:column;padding:18px 20px}
        .bk-head{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:10px;flex-shrink:0}
        .bk-head h3{margin:0;font-size:18px}
        .bk-body{overflow-y:auto;min-height:80px;padding-right:2px}
        .bk-section-title{font-size:12px;font-weight:700;color:var(--pd);margin:10px 0 6px;display:flex;align-items:center;gap:6px}
        .dark .bk-section-title{color:var(--p)}
        .bk-rule{font-size:11px;color:#78909c;font-weight:400;margin-bottom:8px;line-height:1.4}
        .bk-group{border:1px solid var(--bd);border-radius:10px;margin-bottom:10px;overflow:hidden}
        .bk-group-head{padding:7px 10px;background:rgba(92,107,192,0.06);font-size:13px;font-weight:600;display:flex;justify-content:space-between;gap:8px;align-items:center;word-break:break-all}
        .bk-row{display:flex;align-items:center;gap:6px 8px;padding:7px 10px;border-top:1px solid var(--bd);font-size:12px;flex-wrap:wrap}
        .bk-time{font-family:ui-monospace,Consolas,monospace;font-weight:600;color:var(--tx)}
        .bk-meta{color:#78909c}
        .bk-acts{margin-left:auto;display:flex;gap:6px}
        .bk-badge{font-size:10px;padding:1px 6px;border-radius:999px;font-weight:600;background:rgba(38,166,154,.12);color:var(--ac);white-space:nowrap}
        .bk-badge.del{background:rgba(239,83,80,.12);color:var(--er)}
        .bk-badge.warn{background:rgba(251,140,0,.12);color:var(--wa)}
        .bk-btn{padding:3px 9px;font-size:12px;border-width:1px;border-radius:6px;box-shadow:none}
        .bk-empty{text-align:center;color:#78909c;padding:26px 10px;font-size:13px}
        @media(max-width:560px){.set-grid{grid-template-columns:1fr}.ed-bar,.ed-find{padding:8px 12px}.ed-count{width:100%;margin-left:0}.mb.bk-modal{padding:14px 12px;width:96%}}
        </style></head><body class="<?=$dk?>">
        <div class="drop-overlay"><div><?=T('drag_tip')?></div></div>
        <div class="box">
        <header>
            <div style="display:flex;align-items:center;gap:12px">
                <a href="<?=htmlspecialchars($this->uri, ENT_QUOTES, 'UTF-8')?>/" style="font-weight:700;text-decoration:none;color:var(--p);font-size:18px"><?=T('home')?></a>
                <span style="color:var(--bd)">/</span>
                <input class="nav-input" id="pathBar" value="<?=htmlspecialchars($this->req === '/' ? '' : ltrim($this->req, '/'), ENT_QUOTES, 'UTF-8')?>" placeholder="<?=T('path_ph')?>" onkeydown="if(event.key==='Enter') goToPath(this.value)">
            </div>
            <div style="display:flex;gap:10px;align-items:center">
                <button class="ab" onclick="openBackups('')" title="<?=T('backups')?>" style="padding:8px"><?=$I['bk']?></button>
                <button class="ab" onclick="openSettings()" title="<?=T('set_title')?>" style="padding:8px"><?=$I['gear']?></button>
                <?php if(LOG_ENABLED): ?><button onclick="showLogs()" class="ab" title="<?=T('log_title')?>" style="padding:8px"><?=$I['log']?></button><?php endif; ?>
                <button class="tg" onclick="mode()"><svg class="float-icon" width="24" height="24" viewBox="0 0 24 24" fill="#FDB813"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg></button>
                <div style="font-size:13px;font-weight:600"><a href="?l=cn" style="text-decoration:none;color:<?=$lang=='cn'?'var(--p)':'#78909c'?>">CN</a> <span style="color:#cfd8dc">|</span> <a href="?l=en" style="text-decoration:none;color:<?=$lang=='en'?'var(--p)':'#78909c'?>">EN</a> <span style="color:#cfd8dc">|</span> <a href="?l=de" style="text-decoration:none;color:<?=$lang=='de'?'var(--p)':'#78909c'?>">DE</a></div>
            </div>
        </header>
        <div class="bar">
            <?php if($this->req !== '/'): ?>
            <a href="<?=htmlspecialchars($parentLink, ENT_QUOTES, 'UTF-8')?>" class="btn"><?=T('back')?></a>
            <?php endif; ?>
            <form method="post" enctype="multipart/form-data" style="margin:0;display:flex">
                <input type="hidden" name="t" value="<?=$csrf?>"><input type="hidden" name="cur_dir" value="<?=htmlspecialchars($this->req, ENT_QUOTES, 'UTF-8')?>">
                <div class="btn-group">
                    <label class="btn bp" title="<?=T('up')?>"><?=T('up')?><input type="file" name="f[]" hidden multiple onchange="this.form.submit()"></label>
                    <label class="btn bp" title="<?=T('up_folder')?>"><?=T('up_folder')?><input type="file" name="f[]" hidden multiple webkitdirectory mozdirectory onchange="this.form.submit()"></label>
                </div>
            </form>
            <form method="post" style="display:flex;gap:8px;margin:0;flex:1">
                <input type="hidden" name="t" value="<?=$csrf?>"><input type="hidden" name="cur_dir" value="<?=htmlspecialchars($this->req, ENT_QUOTES, 'UTF-8')?>">
                <input name="md" placeholder="<?=T('new')?>" required style="padding:8px 12px;border:2px solid var(--bd);border-radius:8px;outline:none;background:rgba(255,255,255,0.8);color:var(--tx);flex:1;min-width:100px;max-width:200px;font-size:14px">
                <button class="btn"><?=T('cr')?></button>
            </form>
            <div id="batch_acts" class="batch-bar">
                <span><?=T('batch')?>:</span>
                <button type="button" onclick="batchShare()" class="ab" title="<?=T('batch_share')?>"><?=$I['sh']?></button>
                <button type="button" onclick="batchUnshare()" class="ab" title="<?=T('batch_unshare')?>"><?=$I['unsh']?></button>
                <button type="button" onclick="p('cp', null)" class="ab" title="<?=T('cp')?>"><?=$I['cp']?></button>
                <button type="button" onclick="p('mv', null)" class="ab" title="<?=T('mv')?>"><?=$I['mv']?></button>
                <button type="button" onclick="p('rm', null)" class="ab del" title="<?=T('rm')?>"><?=$I['rm']?></button>
            </div>
        </div>
        <div class="main">
            <table>
                <thead><tr>
                    <th style="width:20px;padding-right:0"><input type="checkbox" class="chk" onchange="toggleAll(this)"></th>
                    <th><?=T('nm')?></th><th class="hm"><?=T('sz')?></th><th class="hm"><?=T('tm')?></th><th style="text-align:right"><?=T('ac')?></th>
                </tr></thead>
                <tbody>
                    <?php if(count($l) <= 2): ?><tr><td colspan="5" class="emp-msg"><?=T('emp')?></td></tr>
                    <?php else: foreach($l as $f): if($this->isDenied($f)) continue; $p = $this->path . '/' . $f; $d = is_dir($p); $lk = $dirUrl . '/' . rawurlencode($f); $rp = str_replace('\\', '/', ltrim(substr($p, strlen(S_PATH)), '/\\')); $shr = isset($sm[$rp]) ? $sh[$sm[$rp]] : null; $sTok = $shr ? $sm[$rp] : ''; $st = $chkSt($shr); $stCls = ['', 'ok', 'exp', 'wait']; $stTxt = ['', T('st_ok'), T('st_exp'), T('st_wait')]; $isText = !$d && is_text_file($f); ?>
                    <tr>
                        <td style="padding-right:0"><input type="checkbox" class="chk sel-item" value="<?=htmlspecialchars($f, ENT_QUOTES, 'UTF-8')?>" onchange="updB()"></td>
                        <td><a href="<?=htmlspecialchars($lk, ENT_QUOTES, 'UTF-8')?>" class="lnk" target="<?=$d ? '_self' : '_blank'?>"><?=$d ? $I['d'] : $I['f']?><?=htmlspecialchars($f)?><?php if($shr): ?><span class="badge <?=$stCls[$st]?>"><?=$stTxt[$st]?></span><?php endif; ?></a></td>
                        <td class="hm"><?=$d ? '-' : $this->size(filesize($p))?></td>
                        <td class="hm"><?=date('Y-m-d H:i', filemtime($p))?></td>
                        <td><div class="acts">
                            <?php if(!$d): ?><a href="<?=htmlspecialchars($lk . '?dl=1', ENT_QUOTES, 'UTF-8')?>" class="ab" title="<?=T('dl')?>"><?=$I['dl']?></a><?php endif; ?>
                            <?php if($isText): ?><button type="button" onclick="openEditor(<?=jsq($f)?>, <?=filesize($p)?>)" class="ab" title="<?=T('edit')?>"><?=$I['code']?></button><?php endif; ?>
                            <?php if(!$d): ?><button type="button" onclick="shareFile(<?=jsq($f)?>, <?=jsq($shr ? $sharePayload($sTok, $shr) : null)?>)" class="ab" title="<?=T('sh')?>"><?=$I['sh']?></button><?php endif; ?>
                            <button type="button" onclick="p('rn', <?=jsq($f)?>)" class="ab" title="<?=T('rn')?>"><?=$I['ed']?></button>
                            <button type="button" onclick="p('cp', <?=jsq($f)?>)" class="ab" title="<?=T('cp')?>"><?=$I['cp']?></button>
                            <button type="button" onclick="p('mv', <?=jsq($f)?>)" class="ab" title="<?=T('mv')?>"><?=$I['mv']?></button>
                            <button type="button" onclick="p('rm', <?=jsq($f)?>)" class="ab del" title="<?=T('rm')?>"><?=$I['rm']?></button>
                        </div></td>
                    </tr>
                    <?php endforeach; endif; ?>
                </tbody>
            </table>
        </div>
        <div class="ft">
            <span>&copy; <?=date('Y')?> EasyWebDAV-PHP</span>
            <a href="https://github.com/Andeasw/EasyWebDAV-PHP" target="_blank" class="gh-lnk" title="GitHub Repo">
                <svg width="22" height="22" viewBox="0 0 98 96" xmlns="http://www.w3.org/2000/svg"><path fill-rule="evenodd" clip-rule="evenodd" d="M48.854 0C21.839 0 0 22 0 49.217c0 21.756 13.993 40.172 33.405 46.69 2.427.49 3.316-1.059 3.316-2.362 0-1.141-.08-5.052-.08-9.127-13.59 2.934-16.42-5.867-16.42-5.867-2.184-5.704-5.42-7.17-5.42-7.17-4.448-3.015.324-3.015.324-3.015 4.934.326 7.523 5.052 7.523 5.052 4.367 7.496 11.404 5.378 14.235 4.074.404-3.178 1.699-5.378 3.074-6.6-10.839-1.141-22.243-5.378-22.243-24.283 0-5.378 1.94-9.778 5.014-13.2-.485-1.222-2.184-6.275.486-13.038 0 0 4.125-1.304 13.426 5.052a46.97 46.97 0 0 1 12.214-1.63c4.125 0 8.33.571 12.213 1.63 9.302-6.356 13.427-5.052 13.427-5.052 2.67 6.763.97 11.816.485 13.038 3.155 3.422 5.015 7.822 5.015 13.2 0 18.905-11.404 23.06-22.324 24.283 1.78 1.548 3.316 4.481 3.316 9.126 0 6.6-.08 11.897-.08 13.526 0 1.304.89 2.853 3.316 2.364 19.412-6.52 33.405-24.935 33.405-46.691C97.707 22 75.788 0 48.854 0z"/></svg>
            </a>
        </div>
        </div>

        <!-- Generic action modal -->
        <div id="md" class="mod"><div id="mb_cnt" class="mb sm"><h3 id="mt" style="margin-top:0"></h3><div id="mc"></div><div class="sh-modal-actions"><span id="mleft" style="margin-right:auto"></span><button type="button" class="btn" onclick="cl()"><?=T('cc')?></button><button type="button" class="btn bp" id="mok"><?=T('ok')?></button></div></div></div>

        <!-- Settings modal -->
        <div id="setModal" class="mod" style="display:none"><div class="mb set-modal">
            <h3 style="margin-top:0"><?=T('set_title')?></h3>
            <form method="post">
                <input type="hidden" name="t" value="<?=$csrf?>">
                <input type="hidden" name="cur_dir" value="<?=htmlspecialchars($this->req, ENT_QUOTES, 'UTF-8')?>">
                <input type="hidden" name="settings_form" value="1">
                <div class="form-group" style="margin-bottom:14px">
                    <label class="form-label"><?=T('share_entry')?></label>
                    <input id="setEntryInput" name="entry" class="form-input" value="<?=htmlspecialchars($globalEntry, ENT_QUOTES, 'UTF-8')?>" placeholder="share.php" autocomplete="off" spellcheck="false">
                    <div class="form-hint"><?=T('share_entry_tip')?></div>
                    <div class="form-hint"><?=T('share_link_fmt')?><code><?=htmlspecialchars(BASE, ENT_QUOTES, 'UTF-8')?>/<span id="setEntryPreview"><?=htmlspecialchars($globalEntry, ENT_QUOTES, 'UTF-8')?></span>/s/&lt;<?=T('sh_cus')?>&gt;</code></div>
                </div>
                <div class="set-grid">
                    <div class="form-group">
                        <label class="form-label"><?=T('editor_max')?></label>
                        <input type="number" name="edit_max_mb" class="form-input" min="1" max="50" step="1" value="<?=max(1, intval(round(edit_max_bytes() / 1048576)))?>">
                        <div class="form-hint"><?=T('editor_max_hint')?></div>
                    </div>
                    <div class="form-group">
                        <label class="form-label"><?=T('default_sort')?></label>
                        <select name="default_sort" class="form-select">
                            <?php $sortNow = default_sort_key(); foreach(['name_asc','name_desc','time_desc','time_asc','size_desc','size_asc'] as $sk): ?>
                            <option value="<?=$sk?>"<?=$sortNow === $sk ? ' selected' : ''?>><?=T('sort_' . $sk)?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-group" style="grid-column:1/-1">
                        <label class="set-check"><input type="checkbox" name="editor_backup" value="1" <?=editor_backup_enabled() ? 'checked' : ''?>> <span><?=T('editor_backup')?></span></label>
                        <div class="form-hint"><?=T('editor_backup_hint')?></div>
                    </div>
                    <div class="form-group">
                        <label class="form-label"><?=T('backup_max')?></label>
                        <input type="number" name="backup_max" class="form-input" min="1" max="50" step="1" value="<?=backup_max_count()?>">
                        <div class="form-hint"><?=T('backup_max_hint')?></div>
                    </div>
                    <div class="form-group">
                        <label class="form-label"><?=T('backup_retention')?></label>
                        <input type="number" name="backup_retention_days" class="form-input" min="1" max="365" step="1" value="<?=backup_retention_days()?>">
                        <div class="form-hint"><?=T('backup_retention_hint')?></div>
                    </div>
                    <div class="form-group">
                        <label class="form-label"><?=T('backup_recycle')?></label>
                        <input type="number" name="backup_recycle_days" class="form-input" min="1" max="365" step="1" value="<?=backup_recycle_days()?>">
                        <div class="form-hint"><?=T('backup_recycle_hint')?></div>
                    </div>
                    <div class="form-group" style="display:flex;flex-direction:column;justify-content:center">
                        <label class="set-check"><input type="checkbox" name="backup_keep_latest" value="1" <?=backup_keep_latest() ? 'checked' : ''?>> <span><?=T('backup_keep_latest')?></span></label>
                        <div class="form-hint"><?=T('backup_keep_latest_hint')?></div>
                    </div>
                </div>
                <div style="display:flex;justify-content:flex-end;gap:10px;margin-top:16px">
                    <button type="button" class="btn" onclick="cl()"><?=T('cc')?></button>
                    <button type="submit" class="btn bp" name="set_act" value="save"><?=T('save')?></button>
                </div>
            </form>
        </div></div>

        <!-- Editor modal -->
        <div id="edModal" class="mod" style="display:none"><div class="mb ed-box">
            <div class="ed-head">
                <div class="ed-title"><span id="edName"></span><span id="edMeta" class="ed-meta"></span></div>
                <div class="ed-tools">
                    <span id="edStatus" class="ed-status"></span>
                    <button type="button" class="btn" onclick="closeEditor()"><?=T('cc')?></button>
                    <button type="button" class="btn bp" id="edSave" onclick="saveEditor()"><?=T('save')?></button>
                </div>
            </div>
            <div class="ed-bar">
                <label><?=T('encoding')?> <select id="edEnc" class="form-select"><option value="UTF-8">UTF-8</option><option value="GBK">GBK</option></select></label>
                <button type="button" class="btn ed-btn" onclick="reloadEditor()"><?=T('reload')?></button>
                <button type="button" class="btn ed-btn" id="edFindBtn" onclick="toggleFind()"><?=T('find')?></button>
                <button type="button" class="btn ed-btn" onclick="openBackups(edFile)"><?=T('versions')?></button>
                <span id="edCount" class="ed-count"></span>
            </div>
            <div id="edFindBar" class="ed-find">
                <input id="edFind" class="form-input" placeholder="<?=T('find_ph')?>" autocomplete="off" spellcheck="false">
                <input id="edRepl" class="form-input" placeholder="<?=T('repl_ph')?>" autocomplete="off" spellcheck="false">
                <label><input type="checkbox" id="edCase"> <?=T('case_sensitive')?></label>
                <button type="button" class="btn ed-btn" onclick="edFindNext()"><?=T('find_next')?></button>
                <button type="button" class="btn ed-btn" onclick="edReplaceOne()"><?=T('replace')?></button>
                <button type="button" class="btn ed-btn" onclick="edReplaceAll()"><?=T('replace_all')?></button>
                <span id="edFindInfo" class="ed-find-info"></span>
            </div>
            <div class="ed-wrap">
                <pre id="edLines" class="ed-lines" aria-hidden="true">1</pre>
                <textarea id="edArea" class="ed-area" spellcheck="false" wrap="off" autocomplete="off" autocapitalize="off"></textarea>
            </div>
        </div></div>

        <!-- QR modal -->
        <div id="qrModal" class="mod" style="display:none"><div class="mb sm qr-box">
            <h3><?=T('qr_title')?></h3>
            <div id="qrImg" class="qr-img"></div>
            <input id="qrLink" class="form-input qr-link" readonly>
            <div class="qr-acts">
                <button type="button" class="btn" onclick="downloadQR()"><?=T('download_qr')?></button>
                <button type="button" class="btn bp" onclick="copyLink('qrLink')"><?=T('cpl')?></button>
                <button type="button" class="btn" onclick="cl()"><?=T('cc')?></button>
            </div>
        </div></div>

        <!-- Backup manager modal -->
        <div id="bkModal" class="mod" style="display:none"><div class="mb bk-modal">
            <div class="bk-head"><h3 id="bkTitle"><?=T('backup_title')?></h3><button type="button" class="btn" onclick="closeBackups()"><?=T('cc')?></button></div>
            <div id="bkBody" class="bk-body"></div>
        </div></div>

        <?php if(LOG_ENABLED): ?><div id="logModal" class="mod" style="display:none"><div class="mb" style="max-width:800px"><h3 style="margin-top:0;display:flex;justify-content:space-between;align-items:center"><span><?=T('log_title')?></span><div style="display:flex;gap:8px"><a href="?log_action=download" class="btn" style="font-size:13px"><?=T('log_download')?></a><a href="?log_action=clear" class="btn bd" style="font-size:13px" onclick="return confirm('Clear logs?')"><?=T('log_clear')?></a><button class="btn" onclick="cl()"><?=T('cc')?></button></div></h3><div style="max-height:400px;overflow-y:auto;background:rgba(0,0,0,0.03);border-radius:10px;padding:16px;margin-top:16px"><pre style="margin:0;font-size:12px;line-height:1.5;color:var(--tx)"><?php if(LOG_ENABLED){$log_file=LOG_PATH.'/'.date('Y-m-d').'.log';echo htmlspecialchars(file_exists($log_file)?file_get_contents($log_file):'No logs today.');} ?></pre></div></div></div><?php endif; ?>
        <input id="q_lnk" value="" hidden>
        <script>/*! qrcode-generator v1.4.4 | (c) 2009 Kazuhiko Arase | MIT License | https://github.com/kazuhikoarase/qrcode-generator */
var qrcode=function(){var t=function(t,r){var e=t,n=g[r],o=null,i=0,a=null,u=[],f={},c=function(t,r){o=function(t){for(var r=new Array(t),e=0;e<t;e+=1){r[e]=new Array(t);for(var n=0;n<t;n+=1)r[e][n]=null}return r}(i=4*e+17),l(0,0),l(i-7,0),l(0,i-7),s(),h(),d(t,r),e>=7&&v(t),null==a&&(a=p(e,n,u)),w(a,r)},l=function(t,r){for(var e=-1;e<=7;e+=1)if(!(t+e<=-1||i<=t+e))for(var n=-1;n<=7;n+=1)r+n<=-1||i<=r+n||(o[t+e][r+n]=0<=e&&e<=6&&(0==n||6==n)||0<=n&&n<=6&&(0==e||6==e)||2<=e&&e<=4&&2<=n&&n<=4)},h=function(){for(var t=8;t<i-8;t+=1)null==o[t][6]&&(o[t][6]=t%2==0);for(var r=8;r<i-8;r+=1)null==o[6][r]&&(o[6][r]=r%2==0)},s=function(){for(var t=B.getPatternPosition(e),r=0;r<t.length;r+=1)for(var n=0;n<t.length;n+=1){var i=t[r],a=t[n];if(null==o[i][a])for(var u=-2;u<=2;u+=1)for(var f=-2;f<=2;f+=1)o[i+u][a+f]=-2==u||2==u||-2==f||2==f||0==u&&0==f}},v=function(t){for(var r=B.getBCHTypeNumber(e),n=0;n<18;n+=1){var a=!t&&1==(r>>n&1);o[Math.floor(n/3)][n%3+i-8-3]=a}for(n=0;n<18;n+=1){a=!t&&1==(r>>n&1);o[n%3+i-8-3][Math.floor(n/3)]=a}},d=function(t,r){for(var e=n<<3|r,a=B.getBCHTypeInfo(e),u=0;u<15;u+=1){var f=!t&&1==(a>>u&1);u<6?o[u][8]=f:u<8?o[u+1][8]=f:o[i-15+u][8]=f}for(u=0;u<15;u+=1){f=!t&&1==(a>>u&1);u<8?o[8][i-u-1]=f:u<9?o[8][15-u-1+1]=f:o[8][15-u-1]=f}o[i-8][8]=!t},w=function(t,r){for(var e=-1,n=i-1,a=7,u=0,f=B.getMaskFunction(r),c=i-1;c>0;c-=2)for(6==c&&(c-=1);;){for(var g=0;g<2;g+=1)if(null==o[n][c-g]){var l=!1;u<t.length&&(l=1==(t[u]>>>a&1)),f(n,c-g)&&(l=!l),o[n][c-g]=l,-1==(a-=1)&&(u+=1,a=7)}if((n+=e)<0||i<=n){n-=e,e=-e;break}}},p=function(t,r,e){for(var n=A.getRSBlocks(t,r),o=b(),i=0;i<e.length;i+=1){var a=e[i];o.put(a.getMode(),4),o.put(a.getLength(),B.getLengthInBits(a.getMode(),t)),a.write(o)}var u=0;for(i=0;i<n.length;i+=1)u+=n[i].dataCount;if(o.getLengthInBits()>8*u)throw"code length overflow. ("+o.getLengthInBits()+">"+8*u+")";for(o.getLengthInBits()+4<=8*u&&o.put(0,4);o.getLengthInBits()%8!=0;)o.putBit(!1);for(;!(o.getLengthInBits()>=8*u||(o.put(236,8),o.getLengthInBits()>=8*u));)o.put(17,8);return function(t,r){for(var e=0,n=0,o=0,i=new Array(r.length),a=new Array(r.length),u=0;u<r.length;u+=1){var f=r[u].dataCount,c=r[u].totalCount-f;n=Math.max(n,f),o=Math.max(o,c),i[u]=new Array(f);for(var g=0;g<i[u].length;g+=1)i[u][g]=255&t.getBuffer()[g+e];e+=f;var l=B.getErrorCorrectPolynomial(c),h=k(i[u],l.getLength()-1).mod(l);for(a[u]=new Array(l.getLength()-1),g=0;g<a[u].length;g+=1){var s=g+h.getLength()-a[u].length;a[u][g]=s>=0?h.getAt(s):0}}var v=0;for(g=0;g<r.length;g+=1)v+=r[g].totalCount;var d=new Array(v),w=0;for(g=0;g<n;g+=1)for(u=0;u<r.length;u+=1)g<i[u].length&&(d[w]=i[u][g],w+=1);for(g=0;g<o;g+=1)for(u=0;u<r.length;u+=1)g<a[u].length&&(d[w]=a[u][g],w+=1);return d}(o,n)};f.addData=function(t,r){var e=null;switch(r=r||"Byte"){case"Numeric":e=M(t);break;case"Alphanumeric":e=x(t);break;case"Byte":e=m(t);break;case"Kanji":e=L(t);break;default:throw"mode:"+r}u.push(e),a=null},f.isDark=function(t,r){if(t<0||i<=t||r<0||i<=r)throw t+","+r;return o[t][r]},f.getModuleCount=function(){return i},f.make=function(){if(e<1){for(var t=1;t<40;t++){for(var r=A.getRSBlocks(t,n),o=b(),i=0;i<u.length;i++){var a=u[i];o.put(a.getMode(),4),o.put(a.getLength(),B.getLengthInBits(a.getMode(),t)),a.write(o)}var g=0;for(i=0;i<r.length;i++)g+=r[i].dataCount;if(o.getLengthInBits()<=8*g)break}e=t}c(!1,function(){for(var t=0,r=0,e=0;e<8;e+=1){c(!0,e);var n=B.getLostPoint(f);(0==e||t>n)&&(t=n,r=e)}return r}())},f.createTableTag=function(t,r){t=t||2;var e="";e+='<table style="',e+=" border-width: 0px; border-style: none;",e+=" border-collapse: collapse;",e+=" padding: 0px; margin: "+(r=void 0===r?4*t:r)+"px;",e+='">',e+="<tbody>";for(var n=0;n<f.getModuleCount();n+=1){e+="<tr>";for(var o=0;o<f.getModuleCount();o+=1)e+='<td style="',e+=" border-width: 0px; border-style: none;",e+=" border-collapse: collapse;",e+=" padding: 0px; margin: 0px;",e+=" width: "+t+"px;",e+=" height: "+t+"px;",e+=" background-color: ",e+=f.isDark(n,o)?"#000000":"#ffffff",e+=";",e+='"/>';e+="</tr>"}return e+="</tbody>",e+="</table>"},f.createSvgTag=function(t,r,e,n){var o={};"object"==typeof arguments[0]&&(t=(o=arguments[0]).cellSize,r=o.margin,e=o.alt,n=o.title),t=t||2,r=void 0===r?4*t:r,(e="string"==typeof e?{text:e}:e||{}).text=e.text||null,e.id=e.text?e.id||"qrcode-description":null,(n="string"==typeof n?{text:n}:n||{}).text=n.text||null,n.id=n.text?n.id||"qrcode-title":null;var i,a,u,c,g=f.getModuleCount()*t+2*r,l="";for(c="l"+t+",0 0,"+t+" -"+t+",0 0,-"+t+"z ",l+='<svg version="1.1" xmlns="http://www.w3.org/2000/svg"',l+=o.scalable?"":' width="'+g+'px" height="'+g+'px"',l+=' viewBox="0 0 '+g+" "+g+'" ',l+=' preserveAspectRatio="xMinYMin meet"',l+=n.text||e.text?' role="img" aria-labelledby="'+y([n.id,e.id].join(" ").trim())+'"':"",l+=">",l+=n.text?'<title id="'+y(n.id)+'">'+y(n.text)+"</title>":"",l+=e.text?'<description id="'+y(e.id)+'">'+y(e.text)+"</description>":"",l+='<rect width="100%" height="100%" fill="white" cx="0" cy="0"/>',l+='<path d="',a=0;a<f.getModuleCount();a+=1)for(u=a*t+r,i=0;i<f.getModuleCount();i+=1)f.isDark(a,i)&&(l+="M"+(i*t+r)+","+u+c);return l+='" stroke="transparent" fill="black"/>',l+="</svg>"},f.createDataURL=function(t,r){t=t||2,r=void 0===r?4*t:r;var e=f.getModuleCount()*t+2*r,n=r,o=e-r;return I(e,e,(function(r,e){if(n<=r&&r<o&&n<=e&&e<o){var i=Math.floor((r-n)/t),a=Math.floor((e-n)/t);return f.isDark(a,i)?0:1}return 1}))},f.createImgTag=function(t,r,e){t=t||2,r=void 0===r?4*t:r;var n=f.getModuleCount()*t+2*r,o="";return o+="<img",o+=' src="',o+=f.createDataURL(t,r),o+='"',o+=' width="',o+=n,o+='"',o+=' height="',o+=n,o+='"',e&&(o+=' alt="',o+=y(e),o+='"'),o+="/>"};var y=function(t){for(var r="",e=0;e<t.length;e+=1){var n=t.charAt(e);switch(n){case"<":r+="&lt;";break;case">":r+="&gt;";break;case"&":r+="&amp;";break;case'"':r+="&quot;";break;default:r+=n}}return r};return f.createASCII=function(t,r){if((t=t||1)<2)return function(t){t=void 0===t?2:t;var r,e,n,o,i,a=1*f.getModuleCount()+2*t,u=t,c=a-t,g={"██":"█","█ ":"▀"," █":"▄","  ":" "},l={"██":"▀","█ ":"▀"," █":" ","  ":" "},h="";for(r=0;r<a;r+=2){for(n=Math.floor((r-u)/1),o=Math.floor((r+1-u)/1),e=0;e<a;e+=1)i="█",u<=e&&e<c&&u<=r&&r<c&&f.isDark(n,Math.floor((e-u)/1))&&(i=" "),u<=e&&e<c&&u<=r+1&&r+1<c&&f.isDark(o,Math.floor((e-u)/1))?i+=" ":i+="█",h+=t<1&&r+1>=c?l[i]:g[i];h+="\n"}return a%2&&t>0?h.substring(0,h.length-a-1)+Array(a+1).join("▀"):h.substring(0,h.length-1)}(r);t-=1,r=void 0===r?2*t:r;var e,n,o,i,a=f.getModuleCount()*t+2*r,u=r,c=a-r,g=Array(t+1).join("██"),l=Array(t+1).join("  "),h="",s="";for(e=0;e<a;e+=1){for(o=Math.floor((e-u)/t),s="",n=0;n<a;n+=1)i=1,u<=n&&n<c&&u<=e&&e<c&&f.isDark(o,Math.floor((n-u)/t))&&(i=0),s+=i?g:l;for(o=0;o<t;o+=1)h+=s+"\n"}return h.substring(0,h.length-1)},f.renderTo2dContext=function(t,r){r=r||2;for(var e=f.getModuleCount(),n=0;n<e;n++)for(var o=0;o<e;o++)t.fillStyle=f.isDark(n,o)?"black":"white",t.fillRect(n*r,o*r,r,r)},f};t.stringToBytes=(t.stringToBytesFuncs={default:function(t){for(var r=[],e=0;e<t.length;e+=1){var n=t.charCodeAt(e);r.push(255&n)}return r}}).default,t.createStringToBytes=function(t,r){var e=function(){for(var e=S(t),n=function(){var t=e.read();if(-1==t)throw"eof";return t},o=0,i={};;){var a=e.read();if(-1==a)break;var u=n(),f=n()<<8|n();i[String.fromCharCode(a<<8|u)]=f,o+=1}if(o!=r)throw o+" != "+r;return i}(),n="?".charCodeAt(0);return function(t){for(var r=[],o=0;o<t.length;o+=1){var i=t.charCodeAt(o);if(i<128)r.push(i);else{var a=e[t.charAt(o)];"number"==typeof a?(255&a)==a?r.push(a):(r.push(a>>>8),r.push(255&a)):r.push(n)}}return r}};var r,e,n,o,i,a=1,u=2,f=4,c=8,g={L:1,M:0,Q:3,H:2},l=0,h=1,s=2,v=3,d=4,w=5,p=6,y=7,B=(r=[[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50],[6,30,54],[6,32,58],[6,34,62],[6,26,46,66],[6,26,48,70],[6,26,50,74],[6,30,54,78],[6,30,56,82],[6,30,58,86],[6,34,62,90],[6,28,50,72,94],[6,26,50,74,98],[6,30,54,78,102],[6,28,54,80,106],[6,32,58,84,110],[6,30,58,86,114],[6,34,62,90,118],[6,26,50,74,98,122],[6,30,54,78,102,126],[6,26,52,78,104,130],[6,30,56,82,108,134],[6,34,60,86,112,138],[6,30,58,86,114,142],[6,34,62,90,118,146],[6,30,54,78,102,126,150],[6,24,50,76,102,128,154],[6,28,54,80,106,132,158],[6,32,58,84,110,136,162],[6,26,54,82,110,138,166],[6,30,58,86,114,142,170]],e=1335,n=7973,i=function(t){for(var r=0;0!=t;)r+=1,t>>>=1;return r},(o={}).getBCHTypeInfo=function(t){for(var r=t<<10;i(r)-i(e)>=0;)r^=e<<i(r)-i(e);return 21522^(t<<10|r)},o.getBCHTypeNumber=function(t){for(var r=t<<12;i(r)-i(n)>=0;)r^=n<<i(r)-i(n);return t<<12|r},o.getPatternPosition=function(t){return r[t-1]},o.getMaskFunction=function(t){switch(t){case l:return function(t,r){return(t+r)%2==0};case h:return function(t,r){return t%2==0};case s:return function(t,r){return r%3==0};case v:return function(t,r){return(t+r)%3==0};case d:return function(t,r){return(Math.floor(t/2)+Math.floor(r/3))%2==0};case w:return function(t,r){return t*r%2+t*r%3==0};case p:return function(t,r){return(t*r%2+t*r%3)%2==0};case y:return function(t,r){return(t*r%3+(t+r)%2)%2==0};default:throw"bad maskPattern:"+t}},o.getErrorCorrectPolynomial=function(t){for(var r=k([1],0),e=0;e<t;e+=1)r=r.multiply(k([1,C.gexp(e)],0));return r},o.getLengthInBits=function(t,r){if(1<=r&&r<10)switch(t){case a:return 10;case u:return 9;case f:case c:return 8;default:throw"mode:"+t}else if(r<27)switch(t){case a:return 12;case u:return 11;case f:return 16;case c:return 10;default:throw"mode:"+t}else{if(!(r<41))throw"type:"+r;switch(t){case a:return 14;case u:return 13;case f:return 16;case c:return 12;default:throw"mode:"+t}}},o.getLostPoint=function(t){for(var r=t.getModuleCount(),e=0,n=0;n<r;n+=1)for(var o=0;o<r;o+=1){for(var i=0,a=t.isDark(n,o),u=-1;u<=1;u+=1)if(!(n+u<0||r<=n+u))for(var f=-1;f<=1;f+=1)o+f<0||r<=o+f||0==u&&0==f||a==t.isDark(n+u,o+f)&&(i+=1);i>5&&(e+=3+i-5)}for(n=0;n<r-1;n+=1)for(o=0;o<r-1;o+=1){var c=0;t.isDark(n,o)&&(c+=1),t.isDark(n+1,o)&&(c+=1),t.isDark(n,o+1)&&(c+=1),t.isDark(n+1,o+1)&&(c+=1),0!=c&&4!=c||(e+=3)}for(n=0;n<r;n+=1)for(o=0;o<r-6;o+=1)t.isDark(n,o)&&!t.isDark(n,o+1)&&t.isDark(n,o+2)&&t.isDark(n,o+3)&&t.isDark(n,o+4)&&!t.isDark(n,o+5)&&t.isDark(n,o+6)&&(e+=40);for(o=0;o<r;o+=1)for(n=0;n<r-6;n+=1)t.isDark(n,o)&&!t.isDark(n+1,o)&&t.isDark(n+2,o)&&t.isDark(n+3,o)&&t.isDark(n+4,o)&&!t.isDark(n+5,o)&&t.isDark(n+6,o)&&(e+=40);var g=0;for(o=0;o<r;o+=1)for(n=0;n<r;n+=1)t.isDark(n,o)&&(g+=1);return e+=Math.abs(100*g/r/r-50)/5*10},o),C=function(){for(var t=new Array(256),r=new Array(256),e=0;e<8;e+=1)t[e]=1<<e;for(e=8;e<256;e+=1)t[e]=t[e-4]^t[e-5]^t[e-6]^t[e-8];for(e=0;e<255;e+=1)r[t[e]]=e;var n={glog:function(t){if(t<1)throw"glog("+t+")";return r[t]},gexp:function(r){for(;r<0;)r+=255;for(;r>=256;)r-=255;return t[r]}};return n}();function k(t,r){if(void 0===t.length)throw t.length+"/"+r;var e=function(){for(var e=0;e<t.length&&0==t[e];)e+=1;for(var n=new Array(t.length-e+r),o=0;o<t.length-e;o+=1)n[o]=t[o+e];return n}(),n={getAt:function(t){return e[t]},getLength:function(){return e.length},multiply:function(t){for(var r=new Array(n.getLength()+t.getLength()-1),e=0;e<n.getLength();e+=1)for(var o=0;o<t.getLength();o+=1)r[e+o]^=C.gexp(C.glog(n.getAt(e))+C.glog(t.getAt(o)));return k(r,0)},mod:function(t){if(n.getLength()-t.getLength()<0)return n;for(var r=C.glog(n.getAt(0))-C.glog(t.getAt(0)),e=new Array(n.getLength()),o=0;o<n.getLength();o+=1)e[o]=n.getAt(o);for(o=0;o<t.getLength();o+=1)e[o]^=C.gexp(C.glog(t.getAt(o))+r);return k(e,0).mod(t)}};return n}var A=function(){var t=[[1,26,19],[1,26,16],[1,26,13],[1,26,9],[1,44,34],[1,44,28],[1,44,22],[1,44,16],[1,70,55],[1,70,44],[2,35,17],[2,35,13],[1,100,80],[2,50,32],[2,50,24],[4,25,9],[1,134,108],[2,67,43],[2,33,15,2,34,16],[2,33,11,2,34,12],[2,86,68],[4,43,27],[4,43,19],[4,43,15],[2,98,78],[4,49,31],[2,32,14,4,33,15],[4,39,13,1,40,14],[2,121,97],[2,60,38,2,61,39],[4,40,18,2,41,19],[4,40,14,2,41,15],[2,146,116],[3,58,36,2,59,37],[4,36,16,4,37,17],[4,36,12,4,37,13],[2,86,68,2,87,69],[4,69,43,1,70,44],[6,43,19,2,44,20],[6,43,15,2,44,16],[4,101,81],[1,80,50,4,81,51],[4,50,22,4,51,23],[3,36,12,8,37,13],[2,116,92,2,117,93],[6,58,36,2,59,37],[4,46,20,6,47,21],[7,42,14,4,43,15],[4,133,107],[8,59,37,1,60,38],[8,44,20,4,45,21],[12,33,11,4,34,12],[3,145,115,1,146,116],[4,64,40,5,65,41],[11,36,16,5,37,17],[11,36,12,5,37,13],[5,109,87,1,110,88],[5,65,41,5,66,42],[5,54,24,7,55,25],[11,36,12,7,37,13],[5,122,98,1,123,99],[7,73,45,3,74,46],[15,43,19,2,44,20],[3,45,15,13,46,16],[1,135,107,5,136,108],[10,74,46,1,75,47],[1,50,22,15,51,23],[2,42,14,17,43,15],[5,150,120,1,151,121],[9,69,43,4,70,44],[17,50,22,1,51,23],[2,42,14,19,43,15],[3,141,113,4,142,114],[3,70,44,11,71,45],[17,47,21,4,48,22],[9,39,13,16,40,14],[3,135,107,5,136,108],[3,67,41,13,68,42],[15,54,24,5,55,25],[15,43,15,10,44,16],[4,144,116,4,145,117],[17,68,42],[17,50,22,6,51,23],[19,46,16,6,47,17],[2,139,111,7,140,112],[17,74,46],[7,54,24,16,55,25],[34,37,13],[4,151,121,5,152,122],[4,75,47,14,76,48],[11,54,24,14,55,25],[16,45,15,14,46,16],[6,147,117,4,148,118],[6,73,45,14,74,46],[11,54,24,16,55,25],[30,46,16,2,47,17],[8,132,106,4,133,107],[8,75,47,13,76,48],[7,54,24,22,55,25],[22,45,15,13,46,16],[10,142,114,2,143,115],[19,74,46,4,75,47],[28,50,22,6,51,23],[33,46,16,4,47,17],[8,152,122,4,153,123],[22,73,45,3,74,46],[8,53,23,26,54,24],[12,45,15,28,46,16],[3,147,117,10,148,118],[3,73,45,23,74,46],[4,54,24,31,55,25],[11,45,15,31,46,16],[7,146,116,7,147,117],[21,73,45,7,74,46],[1,53,23,37,54,24],[19,45,15,26,46,16],[5,145,115,10,146,116],[19,75,47,10,76,48],[15,54,24,25,55,25],[23,45,15,25,46,16],[13,145,115,3,146,116],[2,74,46,29,75,47],[42,54,24,1,55,25],[23,45,15,28,46,16],[17,145,115],[10,74,46,23,75,47],[10,54,24,35,55,25],[19,45,15,35,46,16],[17,145,115,1,146,116],[14,74,46,21,75,47],[29,54,24,19,55,25],[11,45,15,46,46,16],[13,145,115,6,146,116],[14,74,46,23,75,47],[44,54,24,7,55,25],[59,46,16,1,47,17],[12,151,121,7,152,122],[12,75,47,26,76,48],[39,54,24,14,55,25],[22,45,15,41,46,16],[6,151,121,14,152,122],[6,75,47,34,76,48],[46,54,24,10,55,25],[2,45,15,64,46,16],[17,152,122,4,153,123],[29,74,46,14,75,47],[49,54,24,10,55,25],[24,45,15,46,46,16],[4,152,122,18,153,123],[13,74,46,32,75,47],[48,54,24,14,55,25],[42,45,15,32,46,16],[20,147,117,4,148,118],[40,75,47,7,76,48],[43,54,24,22,55,25],[10,45,15,67,46,16],[19,148,118,6,149,119],[18,75,47,31,76,48],[34,54,24,34,55,25],[20,45,15,61,46,16]],r=function(t,r){var e={};return e.totalCount=t,e.dataCount=r,e},e={};return e.getRSBlocks=function(e,n){var o=function(r,e){switch(e){case g.L:return t[4*(r-1)+0];case g.M:return t[4*(r-1)+1];case g.Q:return t[4*(r-1)+2];case g.H:return t[4*(r-1)+3];default:return}}(e,n);if(void 0===o)throw"bad rs block @ typeNumber:"+e+"/errorCorrectionLevel:"+n;for(var i=o.length/3,a=[],u=0;u<i;u+=1)for(var f=o[3*u+0],c=o[3*u+1],l=o[3*u+2],h=0;h<f;h+=1)a.push(r(c,l));return a},e}(),b=function(){var t=[],r=0,e={getBuffer:function(){return t},getAt:function(r){var e=Math.floor(r/8);return 1==(t[e]>>>7-r%8&1)},put:function(t,r){for(var n=0;n<r;n+=1)e.putBit(1==(t>>>r-n-1&1))},getLengthInBits:function(){return r},putBit:function(e){var n=Math.floor(r/8);t.length<=n&&t.push(0),e&&(t[n]|=128>>>r%8),r+=1}};return e},M=function(t){var r=a,e=t,n={getMode:function(){return r},getLength:function(t){return e.length},write:function(t){for(var r=e,n=0;n+2<r.length;)t.put(o(r.substring(n,n+3)),10),n+=3;n<r.length&&(r.length-n==1?t.put(o(r.substring(n,n+1)),4):r.length-n==2&&t.put(o(r.substring(n,n+2)),7))}},o=function(t){for(var r=0,e=0;e<t.length;e+=1)r=10*r+i(t.charAt(e));return r},i=function(t){if("0"<=t&&t<="9")return t.charCodeAt(0)-"0".charCodeAt(0);throw"illegal char :"+t};return n},x=function(t){var r=u,e=t,n={getMode:function(){return r},getLength:function(t){return e.length},write:function(t){for(var r=e,n=0;n+1<r.length;)t.put(45*o(r.charAt(n))+o(r.charAt(n+1)),11),n+=2;n<r.length&&t.put(o(r.charAt(n)),6)}},o=function(t){if("0"<=t&&t<="9")return t.charCodeAt(0)-"0".charCodeAt(0);if("A"<=t&&t<="Z")return t.charCodeAt(0)-"A".charCodeAt(0)+10;switch(t){case" ":return 36;case"$":return 37;case"%":return 38;case"*":return 39;case"+":return 40;case"-":return 41;case".":return 42;case"/":return 43;case":":return 44;default:throw"illegal char :"+t}};return n},m=function(r){var e=f,n=t.stringToBytes(r),o={getMode:function(){return e},getLength:function(t){return n.length},write:function(t){for(var r=0;r<n.length;r+=1)t.put(n[r],8)}};return o},L=function(r){var e=c,n=t.stringToBytesFuncs.SJIS;if(!n)throw"sjis not supported.";!function(){var t=n("友");if(2!=t.length||38726!=(t[0]<<8|t[1]))throw"sjis not supported."}();var o=n(r),i={getMode:function(){return e},getLength:function(t){return~~(o.length/2)},write:function(t){for(var r=o,e=0;e+1<r.length;){var n=(255&r[e])<<8|255&r[e+1];if(33088<=n&&n<=40956)n-=33088;else{if(!(57408<=n&&n<=60351))throw"illegal char at "+(e+1)+"/"+n;n-=49472}n=192*(n>>>8&255)+(255&n),t.put(n,13),e+=2}if(e<r.length)throw"illegal char at "+(e+1)}};return i},D=function(){var t=[],r={writeByte:function(r){t.push(255&r)},writeShort:function(t){r.writeByte(t),r.writeByte(t>>>8)},writeBytes:function(t,e,n){e=e||0,n=n||t.length;for(var o=0;o<n;o+=1)r.writeByte(t[o+e])},writeString:function(t){for(var e=0;e<t.length;e+=1)r.writeByte(t.charCodeAt(e))},toByteArray:function(){return t},toString:function(){var r="";r+="[";for(var e=0;e<t.length;e+=1)e>0&&(r+=","),r+=t[e];return r+="]"}};return r},S=function(t){var r=t,e=0,n=0,o=0,i={read:function(){for(;o<8;){if(e>=r.length){if(0==o)return-1;throw"unexpected end of file./"+o}var t=r.charAt(e);if(e+=1,"="==t)return o=0,-1;t.match(/^\s$/)||(n=n<<6|a(t.charCodeAt(0)),o+=6)}var i=n>>>o-8&255;return o-=8,i}},a=function(t){if(65<=t&&t<=90)return t-65;if(97<=t&&t<=122)return t-97+26;if(48<=t&&t<=57)return t-48+52;if(43==t)return 62;if(47==t)return 63;throw"c:"+t};return i},I=function(t,r,e){for(var n=function(t,r){var e=t,n=r,o=new Array(t*r),i={setPixel:function(t,r,n){o[r*e+t]=n},write:function(t){t.writeString("GIF87a"),t.writeShort(e),t.writeShort(n),t.writeByte(128),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(255),t.writeByte(255),t.writeByte(255),t.writeString(","),t.writeShort(0),t.writeShort(0),t.writeShort(e),t.writeShort(n),t.writeByte(0);var r=a(2);t.writeByte(2);for(var o=0;r.length-o>255;)t.writeByte(255),t.writeBytes(r,o,255),o+=255;t.writeByte(r.length-o),t.writeBytes(r,o,r.length-o),t.writeByte(0),t.writeString(";")}},a=function(t){for(var r=1<<t,e=1+(1<<t),n=t+1,i=u(),a=0;a<r;a+=1)i.add(String.fromCharCode(a));i.add(String.fromCharCode(r)),i.add(String.fromCharCode(e));var f,c,g,l=D(),h=(f=l,c=0,g=0,{write:function(t,r){if(t>>>r!=0)throw"length over";for(;c+r>=8;)f.writeByte(255&(t<<c|g)),r-=8-c,t>>>=8-c,g=0,c=0;g|=t<<c,c+=r},flush:function(){c>0&&f.writeByte(g)}});h.write(r,n);var s=0,v=String.fromCharCode(o[s]);for(s+=1;s<o.length;){var d=String.fromCharCode(o[s]);s+=1,i.contains(v+d)?v+=d:(h.write(i.indexOf(v),n),i.size()<4095&&(i.size()==1<<n&&(n+=1),i.add(v+d)),v=d)}return h.write(i.indexOf(v),n),h.write(e,n),h.flush(),l.toByteArray()},u=function(){var t={},r=0,e={add:function(n){if(e.contains(n))throw"dup key:"+n;t[n]=r,r+=1},size:function(){return r},indexOf:function(r){return t[r]},contains:function(r){return void 0!==t[r]}};return e};return i}(t,r),o=0;o<r;o+=1)for(var i=0;i<t;i+=1)n.setPixel(i,o,e(i,o));var a=D();n.write(a);for(var u=function(){var t=0,r=0,e=0,n="",o={},i=function(t){n+=String.fromCharCode(a(63&t))},a=function(t){if(t<0);else{if(t<26)return 65+t;if(t<52)return t-26+97;if(t<62)return t-52+48;if(62==t)return 43;if(63==t)return 47}throw"n:"+t};return o.writeByte=function(n){for(t=t<<8|255&n,r+=8,e+=1;r>=6;)i(t>>>r-6),r-=6},o.flush=function(){if(r>0&&(i(t<<6-r),t=0,r=0),e%3!=0)for(var o=3-e%3,a=0;a<o;a+=1)n+="="},o.toString=function(){return n},o}(),f=a.toByteArray(),c=0;c<f.length;c+=1)u.writeByte(f[c]);return u.flush(),"data:image/gif;base64,"+u};return t}();qrcode.stringToBytesFuncs["UTF-8"]=function(t){return function(t){for(var r=[],e=0;e<t.length;e++){var n=t.charCodeAt(e);n<128?r.push(n):n<2048?r.push(192|n>>6,128|63&n):n<55296||n>=57344?r.push(224|n>>12,128|n>>6&63,128|63&n):(e++,n=65536+((1023&n)<<10|1023&t.charCodeAt(e)),r.push(240|n>>18,128|n>>12&63,128|n>>6&63,128|63&n))}return r}(t)},function(t){"function"==typeof define&&define.amd?define([],t):"object"==typeof exports&&(module.exports=t())}((function(){return qrcode}));
</script>
        <script>
        const L = <?=json_encode($L[$lang], $jsonFlags)?>;
        const CFG = <?=json_encode($jsCfg, $jsonFlags)?>;
        const $ = i => document.getElementById(i);
        const csrf = CFG.csrf, cur = CFG.cur, base = CFG.base, globalEntry = CFG.entry, dirUrl = CFG.dirUrl;

        function showToast(msg, type){
            const t = document.createElement('div');
            t.className = 'toast' + (type === 'err' ? ' err' : '');
            const d = document.createElement('div');
            d.style.flex = '1'; d.textContent = msg; t.appendChild(d);
            const b = document.createElement('button');
            b.className = 'toast-close'; b.innerHTML = '&times;'; b.onclick = () => t.remove();
            t.appendChild(b);
            document.body.appendChild(t);
            setTimeout(() => t.remove(), type === 'err' ? 4500 : 3000);
        }
        function mode(){
            document.body.classList.toggle('dark');
            document.cookie = 'dk=' + (document.body.classList.contains('dark') ? 'dark' : '') + ';path=/;max-age=31536000';
        }
        function showLogs(){ if($('logModal')) $('logModal').style.display = 'flex'; }
        function openSettings(){ if($('setModal')) $('setModal').style.display = 'flex'; }
        function cl(){ ['md','logModal','setModal','qrModal','bkModal'].forEach(id => { if($(id)) $(id).style.display = 'none'; }); }

        // DOM-based form submit (no HTML string escaping issues, safe for special chars in passwords/names)
        function pf(fields){
            const f = document.createElement('form');
            f.style.display = 'none'; f.method = 'post';
            Object.keys(fields).forEach(k => {
                const vals = Array.isArray(fields[k]) ? fields[k] : [fields[k]];
                vals.forEach(v => {
                    const i = document.createElement('input');
                    i.type = 'hidden'; i.name = k; i.value = (v === null || v === undefined) ? '' : String(v);
                    f.appendChild(i);
                });
            });
            const cd = document.createElement('input');
            cd.type = 'hidden'; cd.name = 'cur_dir'; cd.value = cur;
            f.appendChild(cd);
            document.body.appendChild(f); f.submit();
        }
        function goToPath(p){
            p = p.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
            const enc = p.split('/').filter(Boolean).map(encodeURIComponent).join('/');
            window.location.href = base + '/' + CFG.sname + '/' + enc;
        }
        function toggleAll(el){ document.querySelectorAll('.sel-item').forEach(c => { c.checked = el.checked; }); updB(); }
        function updB(){ const n = document.querySelectorAll('.sel-item:checked').length; $('batch_acts').style.display = n > 0 ? 'flex' : 'none'; }
        function getSel(){ return Array.from(document.querySelectorAll('.sel-item:checked')).map(c => c.value); }
        function batchShare(){
            const items = getSel();
            if(!items.length) return;
            pf({ t: csrf, s_act: 'batch_share', 'n[]': items });
        }
        function batchUnshare(){
            const items = getSel();
            if(!items.length) return;
            if(confirm(L.tip + '?')) pf({ t: csrf, s_act: 'batch_unshare', 'n[]': items });
        }

        function p(a, n){
            let items = n ? [n] : getSel();
            if(items.length === 0) return;
            $('md').style.display = 'flex'; $('mb_cnt').className = 'mb sm';
            let tTxt = (a === 'rn' ? L.rn : (a === 'cp' ? L.cp : (a === 'mv' ? L.mv : L.rm)));
            if(items.length > 1) tTxt += ' (' + items.length + ')';
            $('mt').textContent = tTxt;
            const mc = $('mc'); mc.innerHTML = '';
            if($('mleft')) $('mleft').innerHTML = '';
            if(a === 'rm'){
                const pe = document.createElement('p');
                pe.textContent = L.tip + ' ' + (items.length > 1 ? L.del_sel + ' (' + items.length + ')' : '"' + items[0] + '"') + '?';
                mc.appendChild(pe);
            } else {
                if(a === 'rn' && items.length > 1){ alert('Rename one at a time'); cl(); return; }
                const inp = document.createElement('input');
                inp.id = 'iv';
                inp.style.cssText = 'width:100%;padding:12px 16px;border:2px solid var(--bd);border-radius:10px;background:rgba(255,255,255,0.8);color:var(--tx);box-sizing:border-box';
                inp.placeholder = a === 'rn' ? L.nm : L.tar;
                inp.value = a === 'rn' ? items[0] : cur;
                mc.appendChild(inp);
                setTimeout(() => inp.focus(), 50);
            }
            $('mok').className = 'btn ' + (a === 'rm' ? 'bd' : 'bp');
            $('mok').innerText = a === 'rm' ? L.rm : L.ok;
            $('mok').style.display = 'inline-flex';
            $('mok').onclick = () => {
                const val = $('iv') ? $('iv').value : '';
                const f = { t: csrf, act: a, 'n[]': items };
                if(val) f[a === 'rn' ? 'nn' : 'tg'] = val;
                pf(f);
            };
        }

        function normEntry(v){
            v = (v || '').trim().replace(/^\/+/, '');
            if(!v) return '';
            v = v.replace(/\.php$/i, '') + '.php';
            return v;
        }
        function buildLink(tok, entry){
            const e = normEntry(entry) || globalEntry;
            return base + '/' + e + '/s/' + tok;
        }
        function copyText(val, msg){
            if(navigator.clipboard && navigator.clipboard.writeText){
                navigator.clipboard.writeText(val).then(() => showToast(msg)).catch(() => fbCopy(val, msg));
            } else fbCopy(val, msg);
        }
        function copyLink(id){
            const el = $(id);
            copyText(el ? el.value : '', L.sh_ok);
        }
        function copyDirect(){
            const v = $('lnk') ? $('lnk').value : '';
            if(!v) return;
            copyText(v + (v.indexOf('?') === -1 ? '?' : '&') + 'dl=1', L.direct_copied);
        }
        function fbCopy(val, msg){
            const ta = document.createElement('textarea');
            ta.value = val;
            ta.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0';
            document.body.appendChild(ta);
            ta.focus(); ta.select(); ta.setSelectionRange(0, val.length);
            try { document.execCommand('copy'); } catch(e) {}
            ta.remove();
            showToast(msg || L.sh_ok);
        }
        let qrCurrentLink = '';
        function openQR(){
            const link = $('lnk') ? $('lnk').value : '';
            if(!link) return;
            qrCurrentLink = link;
            $('qrLink').value = link;
            const box = $('qrImg');
            box.innerHTML = '';
            try {
                if(typeof qrcode === 'function'){
                    if(qrcode.stringToBytesFuncs && qrcode.stringToBytesFuncs['UTF-8']) qrcode.stringToBytes = qrcode.stringToBytesFuncs['UTF-8'];
                    const qr = qrcode(0, 'M');
                    qr.addData(link);
                    qr.make();
                    box.innerHTML = qr.createSvgTag({ cellSize: 6, margin: 16, scalable: true });
                } else {
                    box.textContent = L.qr_fail;
                }
            } catch(e){ box.textContent = L.qr_fail; }
            $('qrModal').style.display = 'flex';
        }
        function downloadQR(){
            const svg = $('qrImg') ? $('qrImg').querySelector('svg') : null;
            if(!svg || !qrCurrentLink) return;
            const xml = '<' + '?xml version="1.0" encoding="UTF-8"?>\n' + new XMLSerializer().serializeToString(svg);
            const blob = new Blob([xml], { type: 'image/svg+xml;charset=utf-8' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'qrcode-' + new Date().toISOString().slice(0, 10) + '.svg';
            document.body.appendChild(a); a.click(); a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        }
        function prefGet(k, def){ try { const v = localStorage.getItem(k); return v === null ? def : v; } catch(e) { return def; } }
        function prefSet(k, v){ try { localStorage.setItem(k, String(v)); } catch(e) {} }
        function escHtml(s){ return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
        let bkFileFilter = '';
        function closeBackups(){ if($('bkModal')) $('bkModal').style.display = 'none'; }
        async function openBackups(file){
            bkFileFilter = file || '';
            $('bkTitle').textContent = bkFileFilter ? L.versions : L.backup_title;
            $('bkBody').innerHTML = '<div class="bk-empty">' + L.loading + '</div>';
            $('bkModal').style.display = 'flex';
            await loadBackups();
        }
        async function loadBackups(){
            const url = base + '/' + CFG.sname + '?backup_action=list' + (bkFileFilter ? '&file=' + encodeURIComponent(bkFileFilter) : '') + '&_=' + Date.now();
            try {
                const r = await fetch(url, { cache: 'no-store', credentials: 'same-origin' });
                const j = await r.json();
                if(!j || !j.ok) throw new Error((j && j.error) || ('HTTP ' + r.status));
                renderBackups(j);
            } catch(e) {
                $('bkBody').innerHTML = '<div class="bk-empty">' + escHtml(L.load_fail + (e && e.message ? ': ' + e.message : '')) + '</div>';
            }
        }
        function bkGroupLabel(path, prefix){
            return path !== '' ? path : (L.legacy_backup + ' #' + prefix);
        }
        function bkRowHtml(r, isTrash){
            let badges = '';
            if(!isTrash){
                if(r.latest) badges += '<span class="bk-badge">' + escHtml(L.latest_badge) + (r.expires_at === 0 ? ' · ' + escHtml(L.permanent_badge) : '') + '</span>';
            } else {
                badges += '<span class="bk-badge del">' + escHtml(L.recycle_bin) + '</span>';
            }
            let meta = escHtml(r.size_h);
            if(isTrash){
                meta += ' · ' + escHtml(L.deleted_at) + ' ' + escHtml(r.deleted_str) + ' · ' + escHtml(L.days_left.replace('{n}', r.days_left));
            } else if(r.expires_at > 0){
                meta += ' · ' + escHtml(L.expires_at) + ' ' + escHtml(r.expires_str);
            }
            let acts = '';
            if(r.can_restore) acts += '<button type="button" class="btn bp bk-btn" onclick="restoreBackup(\'' + r.id + '\')">' + escHtml(L.restore) + '</button>';
            acts += '<button type="button" class="btn bd bk-btn" onclick="deleteBackup(\'' + r.id + '\')">' + escHtml(L.delete) + '</button>';
            return '<div class="bk-row"><span class="bk-time">' + escHtml(r.time_str) + '</span>' + badges + '<span class="bk-meta">' + meta + '</span><span class="bk-acts">' + acts + '</span></div>';
        }
        function renderBackups(j){
            const recs = Array.isArray(j.records) ? j.records : [];
            const active = recs.filter(r => !r.deleted_at);
            const trash = recs.filter(r => !!r.deleted_at);
            const body = $('bkBody');
            if(recs.length === 0){
                body.innerHTML = '<div class="bk-empty">' + escHtml(bkFileFilter ? L.backup_none : L.no_backups) + '</div>';
                return;
            }
            let html = '<div class="bk-rule">' + escHtml(L.backup_rule_summary.replace('{m}', j.max_backups).replace('{d}', j.retention_days).replace('{r}', j.recycle_days)) + '</div>';
            if(active.length){
                html += '<div class="bk-section-title">' + escHtml(L.active_backups) + '</div>';
                const groups = {};
                active.forEach(r => {
                    const key = r.path !== '' ? r.path : ('#' + r.prefix);
                    if(!groups[key]) groups[key] = { path: r.path, prefix: r.prefix, rows: [] };
                    groups[key].rows.push(r);
                });
                const keys = Object.keys(groups).sort((a, b) => (groups[b].rows[0].time || 0) - (groups[a].rows[0].time || 0));
                keys.forEach(k => {
                    const g = groups[k];
                    html += '<div class="bk-group"><div class="bk-group-head"><span>' + escHtml(bkGroupLabel(g.path, g.prefix)) + '</span><span class="bk-meta">' + g.rows.length + '</span></div>';
                    g.rows.forEach(r => { html += bkRowHtml(r, false); });
                    html += '</div>';
                });
            }
            if(trash.length){
                html += '<div class="bk-section-title">' + escHtml(L.recycle_bin) + ' (' + trash.length + ')</div>';
                const groups = {};
                trash.forEach(r => {
                    const key = r.path !== '' ? r.path : ('#' + r.prefix);
                    if(!groups[key]) groups[key] = { path: r.path, prefix: r.prefix, rows: [] };
                    groups[key].rows.push(r);
                });
                Object.keys(groups).forEach(k => {
                    const g = groups[k];
                    html += '<div class="bk-group"><div class="bk-group-head"><span>' + escHtml(bkGroupLabel(g.path, g.prefix)) + '</span><span class="bk-meta">' + g.rows.length + '</span></div>';
                    g.rows.forEach(r => { html += bkRowHtml(r, true); });
                    html += '</div>';
                });
            }
            body.innerHTML = html;
        }
        async function backupPost(fields){
            const fd = new FormData();
            fd.append('t', csrf);
            Object.keys(fields).forEach(k => fd.append(k, fields[k]));
            const r = await fetch(base + '/' + CFG.sname, { method: 'POST', body: fd, credentials: 'same-origin', headers: { 'X-Requested-With': 'XMLHttpRequest' } });
            const text = await r.text();
            let j = null; try { j = JSON.parse(text); } catch(e) {}
            if(!j) throw new Error('HTTP ' + r.status);
            return j;
        }
        async function restoreBackup(id){
            if(!confirm(L.restore_confirm)) return;
            try {
                const j = await backupPost({ backup_action: 'restore', id: id });
                if(j && j.ok){
                    showToast(L.backup_restored);
                    await loadBackups();
                    if($('edModal').style.display === 'flex' && edFile && j.path){
                        const parts = j.path.split('/');
                        const dir = parts.length > 1 ? '/' + parts.slice(0, -1).join('/') : '/';
                        if(parts[parts.length - 1] === edFile && dir === cur){
                            edDirty = false;
                            loadEditorContent(edFile, $('edEnc').value);
                        }
                    }
                } else showToast((j && j.error) || L.save_fail, 'err');
            } catch(e) { showToast(L.save_fail + (e && e.message ? ': ' + e.message : ''), 'err'); }
        }
        async function deleteBackup(id){
            if(!confirm(L.delete_backup_confirm)) return;
            try {
                const j = await backupPost({ backup_action: 'delete', id: id });
                if(j && j.ok){ showToast(L.backup_deleted); await loadBackups(); }
                else showToast((j && j.error) || L.save_fail, 'err');
            } catch(e) { showToast(L.save_fail, 'err'); }
        }

        function shareFile(n, s){
            if(!s || !s.token){ pf({ t: csrf, s_act: 'c_quick', n: n }); return; }
            const t = s.token;
            const expAt = +s.expires || 0, maxUses = +s.max_uses || 0, curUses = +s.uses || 0, startAt = +s.start_ts || 0;
            const entry = s.entry || '', hasPwd = !!s.hasPwd, created = +s.created || 0, lastAccess = +s.last_access || 0;
            const accessLog = Array.isArray(s.access_log) ? s.access_log : [];
            $('md').style.display = 'flex'; $('mb_cnt').className = 'mb sh-modal'; $('mt').textContent = L.modify;
            const mc = $('mc'); mc.innerHTML = '';
            const wrap = document.createElement('div');
            wrap.innerHTML = `
              <div class="sh-link">
                <div class="sh-link-head"><div class="form-label">${L.lnk}</div><div class="sh-link-acts"><button type="button" class="sh-mini" onclick="copyDirect()">${L.cp_direct}</button><span class="sh-sep">·</span><button type="button" class="sh-mini" onclick="openQR()">${L.qr}</button></div></div>
                <div class="form-row"><input id="lnk" class="form-input" readonly><button type="button" class="btn bp" onclick="copyLink('lnk')">${L.cpl}</button></div>
              </div>
              <div id="shStat" class="sh-meta"></div>
              <div class="sh-grid">
                <div class="form-group"><label class="form-label">${L.sh_cus}</label><input id="ctok" class="form-input" placeholder="${L.tok_ph}" title="${L.tok_tip}" autocomplete="off" spellcheck="false"><div id="ctokMsg" class="sh-msg"></div></div>
                <div class="form-group"><label class="form-label">${L.entry_opt}</label><input id="entry" class="form-input" placeholder="${L.entry_opt_ph}" title="${L.entry_tip}" autocomplete="off" spellcheck="false"><div id="entryMsg" class="sh-msg"></div></div>
                <div class="form-group"><label class="form-label">${L.pwd}</label><div class="pwd-wrap"><input id="pwd" type="password" class="form-input" placeholder="${L.pwd_ph}" autocomplete="new-password"><button type="button" class="pwd-eye" id="pwdEye" onclick="togglePwd()">${L.show}</button></div><div class="sh-pwd-row"><span id="pwdState" class="form-hint"></span><label id="pwdClearWrap" class="sh-clear"><input type="checkbox" id="pwdClear"> ${L.pwd_clear}</label></div></div>
                <div class="form-group"><label class="form-label">${L.exp}</label>
                  <select id="exp" class="form-select"><option value="0">${L.exp_never}</option><option value="86400">${L.exp_1d}</option><option value="604800">${L.exp_7d}</option><option value="2592000">${L.exp_30d}</option><option value="custom">${L.custom}</option></select>
                  <div id="custExp" class="custom-options"><div class="form-row"><input id="expVal" type="number" min="1" class="form-input"><select id="expUnit" class="form-select"><option value="days">${L.days}</option><option value="hours">${L.hours}</option><option value="mins">${L.mins}</option></select></div></div>
                </div>
                <div class="form-group"><label class="form-label">${L.delay}</label>
                  <select id="delay" class="form-select"><option value="0">${L.delay_none}</option><option value="600">${L.delay_10m}</option><option value="3600">${L.delay_1h}</option><option value="custom">${L.custom}</option></select>
                  <div id="custDelay" class="custom-options"><div class="form-row"><input id="delayVal" type="number" min="1" class="form-input"><select id="delayUnit" class="form-select"><option value="days">${L.days}</option><option value="hours">${L.hours}</option><option value="mins">${L.mins}</option></select></div></div>
                </div>
                <div class="form-group"><label class="form-label">${L.max_uses}</label>
                  <select id="max" class="form-select"><option value="0">${L.unlimited}</option><option value="1">${L.uses_1}</option><option value="5">${L.uses_5}</option><option value="10">${L.uses_10}</option><option value="50">${L.uses_50}</option><option value="custom">${L.custom}</option></select>
                  <div id="custMax" class="custom-options"><input id="maxVal" type="number" min="1" class="form-input"></div>
                </div>
              </div>
              <div id="shLogWrap"></div>`;
            mc.appendChild(wrap);

            // defaults remembered from last time
            $('expUnit').value = prefGet('ew_exp_unit', 'days');
            $('expVal').value = prefGet('ew_exp_val', '7');
            $('delayUnit').value = prefGet('ew_delay_unit', 'mins');
            $('delayVal').value = prefGet('ew_delay_val', '30');
            $('maxVal').value = prefGet('ew_max_val', '10');
            if(!$('expUnit').value) $('expUnit').value = 'days';
            if(!$('delayUnit').value) $('delayUnit').value = 'mins';

            $('ctok').value = t;
            $('entry').value = entry || '';
            $('entry').placeholder = L.entry_opt_ph + ' · ' + globalEntry;
            const linkInput = $('lnk');
            const refreshLink = () => {
                const tk = $('ctok').value.trim();
                linkInput.value = tk ? buildLink(tk, $('entry').value) : '';
            };
            refreshLink();
            $('ctok').addEventListener('input', refreshLink);
            $('entry').addEventListener('input', refreshLink);

            const stat = $('shStat');
            const chips = [];
            if(created > 0) chips.push('<span class="sh-chip"><b>' + L.created_at + '</b> ' + new Date(created * 1000).toLocaleString() + '</span>');
            if(startAt > 0 && startAt * 1000 > Date.now()){
                chips.push('<span class="sh-chip warn"><b>' + L.start_at + '</b> ' + new Date(startAt * 1000).toLocaleString() + '</span>');
            }
            chips.push('<span class="sh-chip"><b>' + L.exp_at + '</b> ' + (expAt > 0 ? new Date(expAt * 1000).toLocaleString() : L.exp_never) + '</span>');
            chips.push('<span class="sh-chip"><b>' + L.uses + '</b> ' + curUses + ' / ' + (maxUses === 0 ? '∞' : maxUses) + '</span>');
            if(lastAccess > 0) chips.push('<span class="sh-chip"><b>' + L.last_access + '</b> ' + new Date(lastAccess * 1000).toLocaleString() + '</span>');
            stat.innerHTML = chips.join('');

            const logWrap = $('shLogWrap');
            if(accessLog.length){
                const det = document.createElement('details');
                det.className = 'sh-log';
                const sum = document.createElement('summary');
                sum.textContent = L.access_log + ' (' + accessLog.length + ')';
                det.appendChild(sum);
                const list = document.createElement('div');
                list.className = 'sh-log-list';
                accessLog.slice().reverse().slice(0, 20).forEach(item => {
                    const row = document.createElement('div');
                    row.className = 'sh-log-item';
                    const tm = document.createElement('span');
                    tm.textContent = (item && item.t) ? new Date(item.t * 1000).toLocaleString() : '-';
                    const ip = document.createElement('span');
                    ip.textContent = (item && item.ip) ? item.ip : '-';
                    row.appendChild(tm); row.appendChild(ip); list.appendChild(row);
                });
                det.appendChild(list);
                logWrap.appendChild(det);
            }

            const pwdInput = $('pwd'), pwdEye = $('pwdEye');
            const pwdState = $('pwdState'), pwdClearWrap = $('pwdClearWrap');
            const setPwdVisible = (vis) => {
                pwdInput.type = vis ? 'text' : 'password';
                pwdEye.textContent = vis ? L.hide : L.show;
            };
            setPwdVisible(false);
            window.togglePwd = () => { if(!pwdInput.disabled) setPwdVisible(pwdInput.type === 'password'); };
            if(hasPwd){
                pwdInput.placeholder = L.pwd_keep;
                pwdState.textContent = L.pwd_set_short;
                pwdState.style.color = 'var(--wa)';
                pwdClearWrap.style.display = 'inline-flex';
            } else {
                pwdInput.placeholder = L.pwd_ph;
                pwdState.textContent = L.pwd_none;
                pwdState.style.color = '';
                pwdClearWrap.style.display = 'none';
            }
            $('pwdClear').onchange = function(){
                pwdInput.disabled = this.checked;
                pwdEye.disabled = this.checked;
                if(this.checked){ pwdInput.value = ''; setPwdVisible(false); }
            };

            const now = Math.floor(Date.now() / 1000);
            const nearPreset = (diff, presets) => {
                for(const p of presets){ if(Math.abs(diff - p) <= Math.max(300, p * 0.02)) return p; }
                return null;
            };
            if(expAt > 0){
                const diff = expAt - now;
                const preset = nearPreset(diff, [86400, 604800, 2592000]);
                if(preset) $('exp').value = String(preset);
                else if(diff > 0){
                    $('exp').value = 'custom'; $('custExp').style.display = 'block';
                    if(diff % 86400 === 0){ $('expUnit').value = 'days'; $('expVal').value = diff / 86400; }
                    else if(diff % 3600 === 0){ $('expUnit').value = 'hours'; $('expVal').value = diff / 3600; }
                    else { $('expUnit').value = 'mins'; $('expVal').value = Math.max(1, Math.round(diff / 60)); }
                } else $('exp').value = '0';
            } else $('exp').value = '0';

            if([0, 1, 5, 10, 50].includes(maxUses)) $('max').value = String(maxUses);
            else { $('max').value = 'custom'; $('custMax').style.display = 'block'; $('maxVal').value = maxUses; }

            let delayDiff = startAt > 0 ? startAt - now : 0;
            if(delayDiff < 0) delayDiff = 0;
            const dPreset = delayDiff > 0 ? nearPreset(delayDiff, [600, 3600]) : null;
            if(delayDiff === 0) $('delay').value = '0';
            else if(dPreset) $('delay').value = String(dPreset);
            else {
                $('delay').value = 'custom'; $('custDelay').style.display = 'block';
                if(delayDiff % 86400 === 0){ $('delayUnit').value = 'days'; $('delayVal').value = delayDiff / 86400; }
                else if(delayDiff % 3600 === 0){ $('delayUnit').value = 'hours'; $('delayVal').value = delayDiff / 3600; }
                else { $('delayUnit').value = 'mins'; $('delayVal').value = Math.max(1, Math.round(delayDiff / 60)); }
            }

            $('exp').onchange = function(){ $('custExp').style.display = this.value === 'custom' ? 'block' : 'none'; };
            $('max').onchange = function(){ $('custMax').style.display = this.value === 'custom' ? 'block' : 'none'; };
            $('delay').onchange = function(){ $('custDelay').style.display = this.value === 'custom' ? 'block' : 'none'; };

            // async availability check (token + entry) before save
            let checkTimer = null, checkSeq = 0;
            const setMsg = (id, msg) => {
                const el = $(id);
                if(!el) return;
                el.textContent = msg || '';
                el.style.display = msg ? 'block' : 'none';
            };
            const checkShareFields = (tk, enRaw) => {
                const en = enRaw ? normEntry(enRaw) : '';
                const fd = new FormData();
                fd.append('t', csrf); fd.append('ajax', '1'); fd.append('s_act', 'check');
                fd.append('otok', t); fd.append('ntok', tk); fd.append('entry', en); fd.append('cur_dir', cur);
                return fetch(location.origin + dirUrl + '/', { method: 'POST', body: fd, credentials: 'same-origin', headers: { 'X-Requested-With': 'XMLHttpRequest' } })
                    .then(r => r.json());
            };
            const applyCheck = (j, tk, enRaw) => {
                setMsg('ctokMsg', ''); setMsg('entryMsg', '');
                if(!j) return false;
                if(!j.token_ok) setMsg('ctokMsg', j.token_msg || L.token_invalid);
                if(!j.entry_ok) setMsg('entryMsg', j.entry_msg || L.entry_invalid);
                return !!j.ok;
            };
            const localValidate = (silent) => {
                const tk = $('ctok').value.trim();
                if(!/^[A-Za-z0-9_-]{1,128}$/.test(tk)){ setMsg('ctokMsg', L.token_invalid); if(!silent) showToast(L.token_invalid, 'err'); $('ctok').focus(); return null; }
                const enRaw = $('entry').value.trim();
                if(enRaw !== '' && !/^[A-Za-z0-9][A-Za-z0-9_-]{0,58}\.php$/.test(normEntry(enRaw))){ setMsg('entryMsg', L.entry_invalid); if(!silent) showToast(L.entry_invalid, 'err'); $('entry').focus(); return null; }
                if(tk !== t && (CFG.tokens || []).indexOf(tk) !== -1){ setMsg('ctokMsg', L.token_exists); if(!silent) showToast(L.token_exists, 'err'); $('ctok').focus(); return null; }
                return { tk: tk, enRaw: enRaw, en: enRaw ? normEntry(enRaw) : '' };
            };
            const scheduleCheck = () => {
                clearTimeout(checkTimer);
                checkTimer = setTimeout(() => {
                    const v = localValidate(true);
                    if(!v) return;
                    const seq = ++checkSeq;
                    checkShareFields(v.tk, v.enRaw).then(j => {
                        if(seq !== checkSeq) return;
                        applyCheck(j, v.tk, v.enRaw);
                    }).catch(() => {});
                }, 350);
            };
            $('ctok').addEventListener('input', () => { setMsg('ctokMsg', ''); scheduleCheck(); });
            $('entry').addEventListener('input', () => { setMsg('entryMsg', ''); scheduleCheck(); });

            $('mok').style.display = 'inline-flex'; $('mok').className = 'btn bp'; $('mok').innerText = L.save;
            $('mok').onclick = () => {
                const v = localValidate(false);
                if(!v) return;
                $('mok').disabled = true;
                $('mok').innerText = L.checking;
                checkShareFields(v.tk, v.enRaw).then(j => {
                    $('mok').disabled = false; $('mok').innerText = L.save;
                    if(!applyCheck(j, v.tk, v.enRaw)){ showToast((j && (j.token_msg || j.entry_msg)) || L.check_failed, 'err'); return; }
                    prefSet('ew_exp_unit', $('expUnit').value);
                    prefSet('ew_exp_val', $('expVal').value);
                    prefSet('ew_delay_unit', $('delayUnit').value);
                    prefSet('ew_delay_val', $('delayVal').value);
                    prefSet('ew_max_val', $('maxVal').value);
                    pf({
                        t: csrf, s_act: 'u', n: n, otok: t, ntok: v.tk,
                        entry: v.en,
                        exp: $('exp').value, exp_custom: $('expVal').value, exp_unit: $('expUnit').value,
                        max: $('max').value, max_custom: $('maxVal').value,
                        delay: $('delay').value, delay_val: $('delayVal').value, delay_unit: $('delayUnit').value,
                        pwd: $('pwd').value, pwd_clear: $('pwdClear').checked ? '1' : ''
                    });
                }).catch(() => {
                    $('mok').disabled = false; $('mok').innerText = L.save;
                    showToast(L.check_failed, 'err');
                });
            };

            $('mleft').innerHTML = '';
            const delBtn = document.createElement('button');
            delBtn.type = 'button'; delBtn.className = 'btn bd sh-del';
            delBtn.innerText = L.sh_del;
            delBtn.onclick = () => { if(confirm(L.tip + '?')) pf({ t: csrf, s_act: 'd', n: n, otok: t }); };
            $('mleft').appendChild(delBtn);
        }

        // --- Online text editor ---
        let edFile = '', edDirty = false, edSaving = false, edLineCount = 0, edLoadedEnc = 'UTF-8';
        function fmtSize(b){
            const u = ['B','KB','MB','GB']; let i = 0; b = Number(b) || 0;
            while(b >= 1024 && i < 3){ b /= 1024; i++; }
            return (Math.round(b * 100) / 100) + ' ' + u[i];
        }
        function refreshLines(force){
            const v = $('edArea').value;
            const n = v.split('\n').length;
            if(force || n !== edLineCount){
                edLineCount = n;
                let s = '';
                for(let i = 1; i <= n; i++) s += i + '\n';
                $('edLines').textContent = s;
            }
            $('edLines').scrollTop = $('edArea').scrollTop;
            if($('edCount')) $('edCount').textContent = n + ' ' + L.lines + ' · ' + v.length + ' ' + L.chars;
        }
        function loadEditorContent(name, enc){
            edSaving = false; edDirty = false;
            $('edStatus').textContent = L.loading;
            $('edSave').disabled = true;
            let url = location.origin + dirUrl + '/' + encodeURIComponent(name) + '?raw=1&_=' + Date.now();
            if(enc) url += '&enc=' + encodeURIComponent(enc);
            fetch(url, { cache: 'no-store', credentials: 'same-origin' })
                .then(r => {
                    if(!r.ok) throw new Error('HTTP ' + r.status);
                    const e = (r.headers.get('X-Editor-Encoding') || enc || 'UTF-8').toUpperCase();
                    return r.text().then(t => ({ txt: t, enc: e === 'GBK' ? 'GBK' : 'UTF-8' }));
                })
                .then(res => {
                    $('edArea').value = res.txt;
                    edLoadedEnc = res.enc;
                    $('edEnc').value = edLoadedEnc;
                    refreshLines(true);
                    $('edMeta').textContent = fmtSize(new Blob([res.txt]).size);
                    $('edStatus').textContent = '';
                    $('edSave').disabled = false;
                    edDirty = false;
                    updateFindInfo();
                    $('edArea').focus();
                })
                .catch(() => { $('edStatus').textContent = L.load_fail; $('edSave').disabled = true; });
        }
        function openEditor(name, size){
            if(size > CFG.editMax){ showToast(L.too_large, 'err'); return; }
            edFile = name; edDirty = false; edSaving = false;
            $('edModal').style.display = 'flex';
            $('edName').textContent = name;
            $('edMeta').textContent = fmtSize(size);
            $('edArea').value = ''; refreshLines(true);
            $('edFindBar').style.display = 'none';
            $('edFind').value = ''; $('edRepl').value = ''; $('edCase').checked = false; $('edFindInfo').textContent = '';
            $('edEnc').value = 'UTF-8';
            loadEditorContent(name, '');
        }
        function reloadEditor(){
            if(!edFile) return;
            if(edDirty && !confirm(L.unsaved + '?')) return;
            loadEditorContent(edFile, $('edEnc').value);
        }
        function closeEditor(){
            if(edDirty && !confirm(L.unsaved + '?')) return;
            $('edModal').style.display = 'none';
            edFile = ''; edDirty = false; edSaving = false;
        }
        function splitUtf8Chunks(str, maxBytes){
            const out = [];
            let i = 0;
            const n = str.length;
            while(i < n){
                let bytes = 0, j = i;
                while(j < n){
                    const c = str.charCodeAt(j);
                    let cb = 3, step = 1;
                    if(c < 0x80) cb = 1;
                    else if(c < 0x800) cb = 2;
                    else if(c >= 0xD800 && c <= 0xDBFF && j + 1 < n && str.charCodeAt(j + 1) >= 0xDC00 && str.charCodeAt(j + 1) <= 0xDFFF){ cb = 4; step = 2; }
                    if(bytes + cb > maxBytes && j > i) break;
                    bytes += cb; j += step;
                }
                out.push(str.slice(i, j));
                i = j;
            }
            return out;
        }
        function b64EncodeUtf8(str){
            const bytes = new TextEncoder().encode(str);
            let bin = '';
            const step = 0x8000;
            for(let i = 0; i < bytes.length; i += step){
                bin += String.fromCharCode.apply(null, bytes.subarray(i, i + step));
            }
            return btoa(bin);
        }
        async function saveEditor(){
            if(edSaving || !edFile) return;
            edSaving = true; $('edSave').disabled = true; $('edStatus').textContent = L.saving;
            const content = $('edArea').value;
            const enc = $('edEnc').value;
            const baseUrl = location.origin + dirUrl + '/';
            const parseResp = async (r) => {
                const text = await r.text();
                let j = null;
                try { j = JSON.parse(text); } catch(e) {}
                if(!j){
                    const err = new Error('HTTP ' + r.status + (text ? ': ' + text.slice(0, 160) : ''));
                    err.status = r.status;
                    throw err;
                }
                j.__status = r.status;
                return j;
            };
            const post = (fd) => fetch(baseUrl, { method: 'POST', body: fd, credentials: 'same-origin', headers: { 'X-Requested-With': 'XMLHttpRequest' } });
            const finishOk = (j) => {
                edSaving = false; $('edSave').disabled = false;
                if(j && j.ok){
                    edDirty = false;
                    $('edStatus').textContent = L.save_ok + ' · ' + j.mtime + (j.backup ? ' · ' + L.backed_up : '');
                    $('edMeta').textContent = j.size_h;
                    showToast(L.save_ok);
                } else {
                    const msg = (j && j.error) ? j.error : L.save_fail;
                    $('edStatus').textContent = msg;
                    showToast(msg, 'err');
                }
            };
            const throwIfBad = (j) => {
                if(j && j.ok) return;
                const err = new Error((j && j.error) ? j.error : L.save_fail);
                err.status = (j && j.__status) || 0;
                err.fromJson = true;
                throw err;
            };
            const uploadChunked = async (chunkSize) => {
                const chunks = splitUtf8Chunks(content, chunkSize);
                const beginFd = new FormData();
                beginFd.append('t', csrf); beginFd.append('ajax', '1'); beginFd.append('act', 'save_begin');
                beginFd.append('n', edFile); beginFd.append('cur_dir', cur); beginFd.append('enc', enc);
                beginFd.append('total_bytes', String(new Blob([content]).size)); beginFd.append('total_chunks', String(chunks.length));
                let j = await parseResp(await post(beginFd));
                throwIfBad(j);
                const uploadId = j.upload_id;
                let finished = false;
                try {
                    const total = chunks.length;
                    let nextIdx = 0, done = 0, firstErr = null;
                    $('edStatus').textContent = L.saving + ' (0/' + total + ')';
                    const concurrency = Math.min(6, total);
                    const worker = async () => {
                        while(true){
                            if(firstErr) return;
                            const i = nextIdx++;
                            if(i >= total) return;
                            const cfd = new FormData();
                            cfd.append('t', csrf); cfd.append('ajax', '1'); cfd.append('act', 'save_chunk');
                            cfd.append('upload_id', uploadId); cfd.append('index', String(i)); cfd.append('cur_dir', cur);
                            cfd.append('data_b64', b64EncodeUtf8(chunks[i]));
                            try {
                                const rj = await parseResp(await post(cfd));
                                throwIfBad(rj);
                                done++;
                                $('edStatus').textContent = L.saving + ' (' + done + '/' + total + ')';
                            } catch(err) {
                                if(!firstErr) firstErr = err;
                                return;
                            }
                        }
                    };
                    await Promise.all(Array.from({ length: concurrency }, () => worker()));
                    if(firstErr) throw firstErr;
                    const finFd = new FormData();
                    finFd.append('t', csrf); finFd.append('ajax', '1'); finFd.append('act', 'save_finish');
                    finFd.append('upload_id', uploadId); finFd.append('total_chunks', String(total)); finFd.append('cur_dir', cur);
                    j = await parseResp(await post(finFd));
                    throwIfBad(j);
                    finished = true;
                    return j;
                } finally {
                    if(!finished){
                        const ab = new FormData();
                        ab.append('t', csrf); ab.append('ajax', '1'); ab.append('act', 'save_abort');
                        ab.append('upload_id', uploadId); ab.append('cur_dir', cur);
                        try { await post(ab); } catch(e) {}
                    }
                }
            };
            try {
                const totalBytes = new Blob([content]).size;
                const chunkBytes = CFG.chunkBytes || (32 * 1024);
                const singleMax = Math.min(16 * 1024, Math.max(2 * 1024, Math.floor(chunkBytes * 0.6)));
                let saved = null;
                if(totalBytes <= singleMax){
                    try {
                        const fd = new FormData();
                        fd.append('t', csrf); fd.append('ajax', '1'); fd.append('act', 'save');
                        fd.append('n', edFile); fd.append('cur_dir', cur); fd.append('enc', enc);
                        fd.append('content_b64', b64EncodeUtf8(content));
                        const j = await parseResp(await post(fd));
                        throwIfBad(j);
                        saved = j;
                    } catch(err) {
                        // WAF/ModSecurity may reject single requests; fall back to chunked transport
                        if(!(err && !err.fromJson && (err.status === 412 || err.status === 403 || err.status === 413))) throw err;
                    }
                }
                if(!saved){
                    const sizes = [];
                    let cs = chunkBytes;
                    for(let k = 0; k < 4; k++){
                        sizes.push(cs);
                        if(cs <= 4 * 1024) break;
                        cs = Math.max(4 * 1024, Math.floor(cs / 2));
                    }
                    let lastErr = null;
                    for(const sz of sizes){
                        try { saved = await uploadChunked(sz); break; }
                        catch(err){
                            lastErr = err;
                            const retryable = err && !err.fromJson && (err.status === 412 || err.status === 403 || err.status === 413);
                            if(!retryable) break;
                        }
                    }
                    if(!saved) throw lastErr || new Error(L.save_fail);
                }
                finishOk(saved);
            } catch(err) {
                edSaving = false; $('edSave').disabled = false;
                const msg = L.save_fail + (err && err.message ? ': ' + err.message : '');
                $('edStatus').textContent = msg;
                showToast(msg, 'err');
            }
        }
        // find & replace
        let findTimer = null;
        function toggleFind(){
            const bar = $('edFindBar');
            const show = bar.style.display !== 'flex';
            bar.style.display = show ? 'flex' : 'none';
            if(show){
                const ta = $('edArea');
                if(ta.selectionEnd > ta.selectionStart && !ta.value.slice(ta.selectionStart, ta.selectionEnd).includes('\n')){
                    $('edFind').value = ta.value.slice(ta.selectionStart, ta.selectionEnd);
                }
                $('edFind').focus(); $('edFind').select();
                updateFindInfo();
            } else $('edArea').focus();
        }
        function findOpts(){
            const f = $('edFind').value;
            const cs = $('edCase').checked;
            return { f: f, cs: cs, needle: cs ? f : f.toLowerCase() };
        }
        function countMatches(v, needle, cs){
            if(!needle) return 0;
            const hay = cs ? v : v.toLowerCase();
            let c = 0, pos = 0;
            while(true){
                const idx = hay.indexOf(needle, pos);
                if(idx === -1) break;
                c++; pos = idx + needle.length;
            }
            return c;
        }
        function updateFindInfo(){
            const info = $('edFindInfo');
            if(!info) return;
            const o = findOpts();
            if(!o.f){ info.textContent = ''; return; }
            const c = countMatches($('edArea').value, o.needle, o.cs);
            info.textContent = c ? L.match_n.replace('{n}', c) : L.no_matches;
            info.style.color = c ? '' : 'var(--er)';
        }
        function edFindNext(){
            const ta = $('edArea'), o = findOpts();
            if(!o.f){ $('edFind').focus(); return false; }
            const v = ta.value, hay = o.cs ? v : v.toLowerCase();
            let idx = hay.indexOf(o.needle, ta.selectionEnd);
            if(idx === -1) idx = hay.indexOf(o.needle, 0);
            if(idx === -1){
                $('edFindInfo').textContent = L.no_matches;
                $('edFindInfo').style.color = 'var(--er)';
                return false;
            }
            ta.focus();
            ta.setSelectionRange(idx, idx + o.f.length);
            $('edFindInfo').style.color = '';
            updateFindInfo();
            return true;
        }
        function edReplaceOne(){
            const ta = $('edArea'), o = findOpts();
            if(!o.f) return;
            const s = ta.selectionStart, en = ta.selectionEnd, v = ta.value;
            const sel = v.slice(s, en);
            const same = o.cs ? sel === o.f : sel.toLowerCase() === o.needle;
            if(en > s && same){
                const rep = $('edRepl').value;
                ta.value = v.slice(0, s) + rep + v.slice(en);
                const pos = s + rep.length;
                ta.selectionStart = ta.selectionEnd = pos;
                ta.dispatchEvent(new Event('input'));
                edFindNext();
            } else {
                edFindNext();
            }
        }
        function edReplaceAll(){
            const ta = $('edArea'), o = findOpts();
            if(!o.f) return;
            const v = ta.value, hay = o.cs ? v : v.toLowerCase();
            const rep = $('edRepl').value;
            let out = '', pos = 0, c = 0;
            while(true){
                const idx = hay.indexOf(o.needle, pos);
                if(idx === -1) break;
                out += v.slice(pos, idx) + rep;
                pos = idx + o.f.length;
                c++;
            }
            if(c === 0){
                $('edFindInfo').textContent = L.no_matches;
                $('edFindInfo').style.color = 'var(--er)';
                return;
            }
            out += v.slice(pos);
            const cursor = ta.selectionStart;
            ta.value = out;
            ta.selectionStart = ta.selectionEnd = Math.min(cursor, out.length);
            ta.dispatchEvent(new Event('input'));
            $('edFindInfo').textContent = L.replaced_n.replace('{n}', c);
            $('edFindInfo').style.color = 'var(--ac)';
            showToast(L.replaced_n.replace('{n}', c));
        }
        (function initEditor(){
            const ta = $('edArea');
            if(!ta) return;
            ta.addEventListener('input', () => { edDirty = true; $('edStatus').textContent = L.unsaved; refreshLines(); if($('edFindBar').style.display === 'flex') updateFindInfo(); });
            ta.addEventListener('scroll', () => { $('edLines').scrollTop = ta.scrollTop; });
            ta.addEventListener('keydown', function(e){
                if(e.isComposing) return;
                const mod = e.ctrlKey || e.metaKey;
                if(e.key === 'Tab'){
                    e.preventDefault();
                    const s = this.selectionStart, en = this.selectionEnd, v = this.value;
                    this.value = v.slice(0, s) + '\t' + v.slice(en);
                    this.selectionStart = this.selectionEnd = s + 1;
                    this.dispatchEvent(new Event('input'));
                } else if(e.key === 'Enter' && !e.shiftKey && !mod && !e.altKey){
                    e.preventDefault();
                    const v = this.value, s = this.selectionStart, en = this.selectionEnd;
                    const lineStart = v.lastIndexOf('\n', s - 1) + 1;
                    const before = v.slice(lineStart, s);
                    let indent = (before.match(/^[ \t]*/) || [''])[0];
                    if(/[\{\[\(]$/.test(before.replace(/\s+$/, ''))) indent += '\t';
                    const ins = '\n' + indent;
                    this.value = v.slice(0, s) + ins + v.slice(en);
                    const pos = s + ins.length;
                    this.selectionStart = this.selectionEnd = pos;
                    this.dispatchEvent(new Event('input'));
                } else if(mod && e.key.toLowerCase() === 's'){
                    e.preventDefault(); saveEditor();
                } else if(mod && e.key.toLowerCase() === 'f'){
                    e.preventDefault();
                    if($('edFindBar').style.display !== 'flex') toggleFind();
                    else { $('edFind').focus(); $('edFind').select(); }
                }
            });
            const findEl = $('edFind');
            if(findEl){
                findEl.addEventListener('input', () => { clearTimeout(findTimer); findTimer = setTimeout(updateFindInfo, 150); });
                findEl.addEventListener('keydown', e => { if(e.key === 'Enter'){ e.preventDefault(); edFindNext(); } });
                $('edRepl').addEventListener('keydown', e => { if(e.key === 'Enter'){ e.preventDefault(); edReplaceOne(); } });
                $('edCase').addEventListener('change', updateFindInfo);
            }
        })();

        // --- Settings preview ---
        (function initSettings(){
            const inp = $('setEntryInput'), prev = $('setEntryPreview');
            if(inp && prev) inp.addEventListener('input', () => { prev.textContent = normEntry(inp.value) || globalEntry; });
        })();

        window.onclick = e => {
            if(e.target && e.target.classList && e.target.classList.contains('mod')){
                if(e.target.id === 'edModal') closeEditor();
                else if(e.target.id === 'qrModal') $('qrModal').style.display = 'none';
                else if(e.target.id === 'bkModal') closeBackups();
                else cl();
            }
        };
        document.addEventListener('keydown', e => {
            if(e.key === 'Escape'){
                if($('bkModal') && $('bkModal').style.display === 'flex') closeBackups();
                else if($('qrModal') && $('qrModal').style.display === 'flex') $('qrModal').style.display = 'none';
                else if($('edModal') && $('edModal').style.display === 'flex') closeEditor();
                else cl();
            }
        });

        // Quick share: copy link, optionally open the share settings modal
        if(CFG.quickToken && CFG.quickLink){
            $('q_lnk').value = CFG.quickLink;
            copyLink('q_lnk');
            try {
                const qs = location.search.replace(/([?&])(quick|open)=[^&]+/g, '$1').replace(/[?&]+$/, '').replace(/\?&/, '?').replace(/&{2,}/g, '&');
                history.replaceState(null, '', location.pathname + (qs && qs !== '?' ? qs : ''));
            } catch(err) {}
            if(CFG.quickOpen && CFG.quickShare){
                const q = CFG.quickShare;
                shareFile(q.name, q);
            }
        }
        if(CFG.flash && CFG.flash.msg) showToast(CFG.flash.msg, CFG.flash.type === 'err' ? 'err' : 'ok');

        // Drag & Drop upload
        window.addEventListener('dragover', e => { e.preventDefault(); document.body.classList.add('drop-active'); });
        window.addEventListener('dragleave', e => { if(e.relatedTarget === null || e.target === document.querySelector('.drop-overlay')) document.body.classList.remove('drop-active'); });
        window.addEventListener('drop', e => {
            e.preventDefault(); document.body.classList.remove('drop-active');
            if(e.dataTransfer.files.length > 0){
                const dt = new FormData();
                dt.append('t', csrf); dt.append('cur_dir', cur);
                for(let i = 0; i < e.dataTransfer.files.length; i++) dt.append('f[]', e.dataTransfer.files[i]);
                showToast('Uploading...');
                fetch(location.origin + location.pathname + location.search, { method: 'POST', body: dt }).then(r => { if(r.ok) window.location.reload(); });
            }
        });
        </script></body></html><?php
    }
}
