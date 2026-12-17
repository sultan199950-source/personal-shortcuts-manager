<?php
// ============================================================
//  مدير الاختصارات الشخصية - ملف واحد متكامل
//  تطوير: سلطان حمود الحجري | 95633155
// ============================================================

session_start(['cookie_httponly'=>true,'cookie_samesite'=>'Lax','cookie_secure'=>!empty($_SERVER['HTTPS'])]);
if (empty($_SESSION['csrf_token'])) $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
function csrfToken() { return $_SESSION['csrf_token']; }

// ==================== إعدادات قاعدة البيانات ====================
// ضع القيم الحقيقية في متغيرات بيئة الخادم، ولا ترفعها إلى GitHub
define('DB_HOST', getenv('DB_HOST') ?: 'localhost');
define('DB_NAME', getenv('DB_NAME') ?: 'webshortcuts');
define('DB_USER', getenv('DB_USER') ?: 'root');
define('DB_PASS', getenv('DB_PASS') ?: '');

function getDB() {
    static $conn = null;
    if ($conn !== null) return $conn;
    try {
        $conn = new PDO(
            'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4',
            DB_USER, DB_PASS,
            [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
                PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci"
            ]
        );
    } catch (PDOException $e) {
        error_log('DB Error: ' . $e->getMessage());
        $conn = null;
    }
    return $conn;
}

// ==================== دوال مساعدة ====================
function isLoggedIn()  { return isset($_SESSION['user_id']); }
function isAdmin()     { return isset($_SESSION['role']) && $_SESSION['role'] === 'admin'; }
function uid()         { return $_SESSION['user_id'] ?? 0; }
function uname()       { return $_SESSION['username'] ?? ''; }
function h($s)         { return htmlspecialchars($s, ENT_QUOTES, 'UTF-8'); }
function jsonOut($data){ header('Content-Type: application/json; charset=utf-8'); echo json_encode($data, JSON_UNESCAPED_UNICODE); exit; }

function validateUrl($url) {
    $url = trim($url);
    if (!preg_match('/^https?:\/\//i', $url)) $url = 'https://' . $url;
    return filter_var($url, FILTER_VALIDATE_URL) ? $url : null;
}

// ==================== توجيه الطلبات ====================
$page   = $_GET['page']   ?? 'home';
$action = $_POST['action'] ?? $_GET['action'] ?? '';

// طلبات API (JSON)
if (!empty($action)) {
    handleAction($action);
    exit;
}

// صفحات الموقع
if (!isLoggedIn() && !in_array($page, ['login', 'register'])) {
    header('Location: ?page=login'); exit;
}
if (isLoggedIn() && in_array($page, ['login', 'register'])) {
    header('Location: ?page=home'); exit;
}

// ==================== معالج الـ API ====================
function handleAction($action) {
    header('Content-Type: application/json; charset=utf-8');
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
        $sent = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($_POST['csrf_token'] ?? '');
        if (!is_string($sent) || !hash_equals(csrfToken(), $sent)) {
            http_response_code(403);
            jsonOut(['success' => false, 'message' => 'انتهت الجلسة، حدّث الصفحة وحاول مرة أخرى']);
        }
    }

    if (!isLoggedIn() && !in_array($action, ['login_submit', 'register_submit'])) {
        http_response_code(401);
        jsonOut(['success' => false, 'message' => 'يجب تسجيل الدخول أولاً']);
    }

    $db = getDB();
    if (!$db && !in_array($action, ['login_submit', 'register_submit'])) {
        http_response_code(500);
        jsonOut(['success' => false, 'message' => 'فشل الاتصال بقاعدة البيانات']);
    }

    try {
        switch ($action) {

            // ---- تسجيل الدخول ----
            case 'login_submit':
                $username = trim($_POST['username'] ?? '');
                $password = $_POST['password'] ?? '';
                if (empty($username) || empty($password))
                    jsonOut(['success' => false, 'message' => 'الرجاء إدخال اسم المستخدم وكلمة المرور']);
                $db = getDB();
                if (!$db) jsonOut(['success' => false, 'message' => 'خطأ في الاتصال بقاعدة البيانات']);
                $st = $db->prepare("SELECT id,username,password,role,is_active FROM users WHERE username=? OR email=?");
                $st->execute([$username, $username]);
                $user = $st->fetch();
                if (!$user || !password_verify($password, $user['password']))
                    jsonOut(['success' => false, 'message' => 'اسم المستخدم أو كلمة المرور غير صحيحة']);
                if (!$user['is_active'])
                    jsonOut(['success' => false, 'message' => 'الحساب غير نشط، تواصل مع الإدارة']);
                session_regenerate_id(true);
                $_SESSION['user_id']  = $user['id'];
                $_SESSION['username'] = $user['username'];
                $_SESSION['role']     = $user['role'];
                jsonOut(['success' => true, 'redirect' => '?page=home']);

            // ---- تسجيل مستخدم جديد ----
            case 'register_submit':
                $username = trim($_POST['username'] ?? '');
                $email    = trim($_POST['email']    ?? '');
                $password = $_POST['password']         ?? '';
                $confirm  = $_POST['confirm_password'] ?? '';
                if (empty($username) || empty($email) || empty($password))
                    jsonOut(['success' => false, 'message' => 'جميع الحقول مطلوبة']);
                if ($password !== $confirm)
                    jsonOut(['success' => false, 'message' => 'كلمة المرور غير متطابقة']);
                if (strlen($password) < 10)
                    jsonOut(['success' => false, 'message' => 'كلمة المرور يجب أن تكون 10 أحرف على الأقل']);
                if (!filter_var($email, FILTER_VALIDATE_EMAIL))
                    jsonOut(['success' => false, 'message' => 'البريد الإلكتروني غير صالح']);
                $db = getDB();
                if (!$db) jsonOut(['success' => false, 'message' => 'خطأ في الاتصال بقاعدة البيانات']);
                $chk = $db->prepare("SELECT id FROM users WHERE username=? OR email=?");
                $chk->execute([$username, $email]);
                if ($chk->rowCount() > 0)
                    jsonOut(['success' => false, 'message' => 'اسم المستخدم أو البريد موجود بالفعل']);
                $hash = password_hash($password, PASSWORD_DEFAULT);
                $db->prepare("INSERT INTO users (username,password,email,role,is_active) VALUES (?,?,?,'user',1)")
                   ->execute([$username, $hash, $email]);
                jsonOut(['success' => true, 'message' => 'تم التسجيل بنجاح، يمكنك تسجيل الدخول الآن']);

            // ---- تسجيل الخروج ----
            case 'logout':
                session_destroy();
                jsonOut(['success' => true, 'redirect' => '?page=login']);

            // ---- جلب البيانات ----
            case 'get_data':
                $sql = "SELECT s.id, s.name, s.color, s.sort_order,
                            COALESCE(JSON_ARRAYAGG(
                                JSON_OBJECT('id',l.id,'name',l.name,'url',l.url,'clicks',l.clicks)
                            ),'[]') as links
                        FROM sections s
                        LEFT JOIN links l ON l.section_id=s.id AND l.user_id=s.user_id
                        WHERE s.user_id=?
                        GROUP BY s.id ORDER BY s.sort_order ASC";
                $st = $db->prepare($sql);
                $st->execute([uid()]);
                $rows = $st->fetchAll();
                foreach ($rows as &$r) {
                    $r['links'] = json_decode($r['links'], true);
                    if (empty($r['links'][0]['id'])) $r['links'] = [];
                }
                jsonOut(['success' => true, 'data' => $rows]);

            // ---- إضافة قسم ----
            case 'add_section':
                $input = json_decode(file_get_contents('php://input'), true);
                $name  = trim($input['name']  ?? '');
                $color = trim($input['color'] ?? '#3b5998');
                if (empty($name)) jsonOut(['success' => false, 'message' => 'الرجاء إدخال اسم القسم']);
                $chk = $db->prepare("SELECT id FROM sections WHERE user_id=? AND name=?");
                $chk->execute([uid(), $name]);
                if ($chk->rowCount() > 0) jsonOut(['success' => false, 'message' => 'يوجد قسم بنفس الاسم']);
                $ord = $db->prepare("SELECT MAX(sort_order) FROM sections WHERE user_id=?");
                $ord->execute([uid()]);
                $max = (int)$ord->fetchColumn();
                $ins = $db->prepare("INSERT INTO sections (user_id,name,color,sort_order) VALUES (?,?,?,?)");
                $ins->execute([uid(), $name, $color, $max + 1]);
                $id = $db->lastInsertId();
                jsonOut(['success' => true, 'message' => 'تم إضافة القسم', 'section' => ['id' => $id, 'name' => $name, 'color' => $color, 'links' => []]]);

            // ---- حذف قسم ----
            case 'delete_section':
                $input = json_decode(file_get_contents('php://input'), true);
                $sid   = intval($input['section_id'] ?? 0);
                if (!$sid) jsonOut(['success' => false, 'message' => 'معرف القسم غير صحيح']);
                $st = $db->prepare("DELETE FROM sections WHERE id=? AND user_id=?");
                $st->execute([$sid, uid()]);
                if ($st->rowCount() === 0) jsonOut(['success' => false, 'message' => 'القسم غير موجود أو لا يخصك']);
                jsonOut(['success' => true, 'message' => 'تم حذف القسم']);

            // ---- إضافة رابط ----
            case 'add_link':
                $input = json_decode(file_get_contents('php://input'), true);
                $sid   = intval($input['section_id'] ?? 0);
                $name  = trim($input['name'] ?? '');
                $url   = validateUrl($input['url'] ?? '');
                if (!$sid)   jsonOut(['success' => false, 'message' => 'الرجاء اختيار القسم']);
                if (!$name)  jsonOut(['success' => false, 'message' => 'الرجاء إدخال اسم الموقع']);
                if (!$url)   jsonOut(['success' => false, 'message' => 'الرابط غير صحيح']);
                $chk = $db->prepare("SELECT id FROM sections WHERE id=? AND user_id=?");
                $chk->execute([$sid, uid()]);
                if ($chk->rowCount() === 0) jsonOut(['success' => false, 'message' => 'القسم غير موجود أو لا يخصك']);
                $ord = $db->prepare("SELECT MAX(sort_order) FROM links WHERE section_id=?");
                $ord->execute([$sid]);
                $max = (int)$ord->fetchColumn();
                $ins = $db->prepare("INSERT INTO links (user_id,section_id,name,url,sort_order) VALUES (?,?,?,?,?)");
                $ins->execute([uid(), $sid, $name, $url, $max + 1]);
                $id = $db->lastInsertId();
                jsonOut(['success' => true, 'message' => 'تم إضافة الرابط', 'link' => ['id' => $id, 'name' => $name, 'url' => $url]]);

            // ---- حذف رابط ----
            case 'delete_link':
                $input = json_decode(file_get_contents('php://input'), true);
                $lid   = intval($input['link_id'] ?? 0);
                if (!$lid) jsonOut(['success' => false, 'message' => 'معرف الرابط غير صحيح']);
                $st = $db->prepare("DELETE FROM links WHERE id=? AND user_id=?");
                $st->execute([$lid, uid()]);
                if ($st->rowCount() === 0) jsonOut(['success' => false, 'message' => 'الرابط غير موجود أو لا يخصك']);
                jsonOut(['success' => true, 'message' => 'تم حذف الرابط']);

            // ---- تعديل رابط ----
            case 'update_link':
                $input = json_decode(file_get_contents('php://input'), true);
                $lid   = intval($input['link_id'] ?? 0);
                $name  = trim($input['name'] ?? '');
                $url   = validateUrl($input['url'] ?? '');
                if (!$lid)  jsonOut(['success' => false, 'message' => 'معرف الرابط مطلوب']);
                if (!$name) jsonOut(['success' => false, 'message' => 'الرجاء إدخال اسم الموقع']);
                if (!$url)  jsonOut(['success' => false, 'message' => 'الرابط غير صحيح']);
                $chk = $db->prepare("SELECT id FROM links WHERE id=? AND user_id=?");
                $chk->execute([$lid, uid()]);
                if ($chk->rowCount() === 0) jsonOut(['success' => false, 'message' => 'الرابط غير موجود أو لا يخصك']);
                $db->prepare("UPDATE links SET name=?,url=? WHERE id=? AND user_id=?")->execute([$name, $url, $lid, uid()]);
                jsonOut(['success' => true, 'message' => 'تم تحديث الرابط']);

            // ---- تسجيل نقرة ----
            case 'click':
                $lid = intval($_POST['link_id'] ?? 0);
                if (!$lid) jsonOut(['success' => false, 'message' => 'معرف الرابط مطلوب']);
                $db->prepare("UPDATE links SET clicks=clicks+1 WHERE id=? AND user_id=?")->execute([$lid, uid()]);
                jsonOut(['success' => true]);

            // ---- بحث ----
            case 'search':
                $q = trim($_GET['q'] ?? '');
                if (strlen($q) < 2) jsonOut(['success' => true, 'data' => []]);
                $like = "%$q%";
                $st = $db->prepare("SELECT l.id as link_id, l.name as link_name, l.url, l.clicks,
                                           s.id as section_id, s.name as section_name, s.color
                                    FROM links l JOIN sections s ON l.section_id=s.id
                                    WHERE l.user_id=? AND (l.name LIKE ? OR l.url LIKE ? OR s.name LIKE ?)
                                    ORDER BY l.clicks DESC LIMIT 30");
                $st->execute([uid(), $like, $like, $like]);
                jsonOut(['success' => true, 'data' => $st->fetchAll()]);

            // ---- تصدير البيانات ----
            case 'export':
                $sql = "SELECT s.name, s.color, s.sort_order,
                            COALESCE(JSON_ARRAYAGG(
                                JSON_OBJECT('name',l.name,'url',l.url,'sort_order',l.sort_order,'clicks',l.clicks)
                            ),'[]') as links
                        FROM sections s
                        LEFT JOIN links l ON l.section_id=s.id AND l.user_id=s.user_id
                        WHERE s.user_id=?
                        GROUP BY s.id ORDER BY s.sort_order ASC";
                $st = $db->prepare($sql);
                $st->execute([uid()]);
                $rows = $st->fetchAll();
                foreach ($rows as &$r) {
                    $r['links'] = json_decode($r['links'], true);
                    if (empty($r['links'][0]['name'])) $r['links'] = [];
                }
                jsonOut(['success' => true, 'data' => $rows]);

            // ---- استيراد البيانات ----
            case 'import':
                $input = json_decode(file_get_contents('php://input'), true);
                if (!isset($input['data']) || !is_array($input['data']))
                    jsonOut(['success' => false, 'message' => 'بيانات غير صالحة']);
                $db->beginTransaction();
                try {
                    $db->prepare("DELETE FROM links WHERE user_id=?")->execute([uid()]);
                    $db->prepare("DELETE FROM sections WHERE user_id=?")->execute([uid()]);
                    foreach ($input['data'] as $sec) {
                        $si = $db->prepare("INSERT INTO sections (user_id,name,color,sort_order) VALUES (?,?,?,?)");
                        $si->execute([uid(), $sec['name'], $sec['color'], $sec['sort_order'] ?? 1]);
                        $secId = $db->lastInsertId();
                        if (!empty($sec['links'])) {
                            $li = $db->prepare("INSERT INTO links (user_id,section_id,name,url,sort_order,clicks) VALUES (?,?,?,?,?,?)");
                            foreach ($sec['links'] as $lnk) {
                                $li->execute([uid(), $secId, $lnk['name'], $lnk['url'], $lnk['sort_order'] ?? 1, $lnk['clicks'] ?? 0]);
                            }
                        }
                    }
                    $db->commit();
                    jsonOut(['success' => true, 'message' => 'تم استيراد البيانات بنجاح']);
                } catch (Exception $ex) {
                    $db->rollBack();
                    jsonOut(['success' => false, 'message' => $ex->getMessage()]);
                }

            // ---- إدارة المستخدمين (أدمن) ----
            case 'admin_toggle_user':
                if (!isAdmin()) jsonOut(['success' => false, 'message' => 'غير مصرح']);
                $uid2 = intval($_POST['user_id'] ?? 0);
                $db->prepare("UPDATE users SET is_active = NOT is_active WHERE id=?")->execute([$uid2]);
                jsonOut(['success' => true, 'message' => 'تم تغيير حالة المستخدم']);

            case 'admin_delete_user':
                if (!isAdmin()) jsonOut(['success' => false, 'message' => 'غير مصرح']);
                $uid2 = intval($_POST['user_id'] ?? 0);
                if ($uid2 === uid()) jsonOut(['success' => false, 'message' => 'لا يمكنك حذف حسابك']);
                $db->prepare("DELETE FROM users WHERE id=?")->execute([$uid2]);
                jsonOut(['success' => true, 'message' => 'تم حذف المستخدم']);

            case 'admin_reset_password':
                if (!isAdmin()) jsonOut(['success' => false, 'message' => 'غير مصرح']);
                $uid2    = intval($_POST['user_id'] ?? 0);
                $plain = bin2hex(random_bytes(6)); $newpass = password_hash($plain, PASSWORD_DEFAULT);
                $db->prepare("UPDATE users SET password=? WHERE id=?")->execute([$newpass, $uid2]);
                jsonOut(['success' => true, 'message' => 'كلمة المرور المؤقتة: '.$plain]);

            case 'admin_update_secret':
                if (!isAdmin()) jsonOut(['success' => false, 'message' => 'غير مصرح']);
                $code = trim($_POST['secret_code'] ?? '');
                if (!$code) jsonOut(['success' => false, 'message' => 'الرمز السري فارغ']);
                $db->prepare("INSERT INTO settings (setting_key,setting_value) VALUES ('secret_code',?)
                              ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)")->execute([$code]);
                jsonOut(['success' => true, 'message' => 'تم تحديث الرمز السري']);

            case 'admin_get_users':
                if (!isAdmin()) jsonOut(['success' => false, 'message' => 'غير مصرح']);
                $users = $db->query("SELECT id,username,email,role,is_active,created_at FROM users ORDER BY id")->fetchAll();
                $secret = $db->query("SELECT setting_value FROM settings WHERE setting_key='secret_code'")->fetchColumn();
                jsonOut(['success' => true, 'users' => $users, 'secret' => $secret]);

            default:
                jsonOut(['success' => false, 'message' => 'إجراء غير معروف']);
        }
    } catch (Exception $e) {
        http_response_code(500);
        jsonOut(['success' => false, 'message' => $e->getMessage()]);
    }
}

// ==================== بدء HTML ====================
?><!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>مدير الاختصارات الشخصية</title>
<style>
/* ======= Reset & Variables ======= */
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
:root {
    --primary:   #3b5998;
    --primary-d: #2d4373;
    --green:     #2ecc71;
    --green-d:   #27ae60;
    --red:       #e74c3c;
    --orange:    #f39c12;
    --bg:        #f0f2f5;
    --dark:      #2c3e50;
    --shadow:    0 4px 15px rgba(0,0,0,0.1);
    --radius:    12px;
}
body { font-family: 'Segoe UI', Tahoma, sans-serif; background: var(--bg); color: var(--dark); direction: rtl; }

/* ======= AUTH PAGES ======= */
.auth-body {
    min-height: 100vh;
    background: linear-gradient(135deg,#1a2a5e 0%,#3b5998 55%,#1a5c38 100%);
    display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 20px;
}
.service-card {
    background: rgba(255,255,255,0.13); backdrop-filter: blur(12px);
    border: 1px solid rgba(255,255,255,0.25); border-radius: 20px;
    padding: 26px 30px; max-width: 820px; width: 100%; margin-bottom: 20px;
    color: #fff; text-align: center;
}
.service-card h1 { font-size: 1.65rem; margin-bottom: 7px; }
.service-card p  { font-size: 0.93rem; opacity: .85; margin-bottom: 20px; }
.feat-grid { display: grid; grid-template-columns: repeat(auto-fit,minmax(140px,1fr)); gap: 11px; }
.feat-item { background: rgba(255,255,255,0.15); border-radius: 12px; padding: 13px 9px; transition: background .3s; }
.feat-item:hover { background: rgba(255,255,255,0.27); }
.feat-item .fi  { font-size: 1.7rem; margin-bottom: 6px; }
.feat-item .ft  { font-size: .86rem; font-weight: 700; margin-bottom: 3px; }
.feat-item .fd  { font-size: .76rem; opacity: .82; line-height: 1.4; }
.auth-box {
    background: #fff; border-radius: 20px; padding: 34px 36px;
    width: 100%; max-width: 420px; box-shadow: 0 10px 40px rgba(0,0,0,.22);
}
.auth-box h2 { text-align: center; color: var(--primary); margin-bottom: 22px; font-size: 1.35rem; }
.auth-box h2.green { color: var(--green); }
.form-group { margin-bottom: 16px; }
.form-group label { display: block; margin-bottom: 5px; font-weight: 600; color: #444; font-size: .88rem; }
.form-group input {
    width: 100%; padding: 11px 14px; border: 2px solid #e0e0e0; border-radius: 10px;
    font-size: .97rem; background: #fafafa; transition: border-color .3s, box-shadow .3s;
}
.form-group input:focus { outline: none; border-color: var(--primary); background: #fff; box-shadow: 0 0 0 3px rgba(59,89,152,.12); }
.form-group input.green-focus:focus { border-color: var(--green); box-shadow: 0 0 0 3px rgba(46,204,113,.12); }
.btn-full {
    width: 100%; padding: 12px; border: none; border-radius: 10px;
    font-size: 1.03rem; font-weight: 700; cursor: pointer; transition: all .3s;
}
.btn-blue  { background: linear-gradient(135deg,var(--primary),var(--primary-d)); color: #fff; }
.btn-blue:hover  { transform: translateY(-2px); box-shadow: 0 6px 18px rgba(59,89,152,.35); }
.btn-green { background: linear-gradient(135deg,var(--green),var(--green-d)); color: #fff; }
.btn-green:hover { transform: translateY(-2px); box-shadow: 0 6px 18px rgba(46,204,113,.35); }
.auth-links { text-align: center; margin-top: 14px; }
.auth-links a { color: var(--primary); text-decoration: none; font-weight: 600; font-size: .9rem; }
.auth-links a:hover { text-decoration: underline; }
.auth-msg { padding: 10px 13px; border-radius: 8px; font-size: .88rem; margin-bottom: 14px; text-align: center; }
.auth-msg.err  { color: var(--red);   background: #fdeaea; border-right: 4px solid var(--red); }
.auth-msg.ok   { color: var(--green-d); background: #e8f5e9; border-right: 4px solid var(--green); }
.dev-footer { margin-top: 18px; text-align: center; color: rgba(255,255,255,.78); font-size: .82rem; line-height: 1.8; }
.dev-footer strong { color: #fff; font-size: .88rem; }
.dev-footer a  { color: #a8f0c6; text-decoration: none; font-weight: 600; }
.dev-footer a:hover { text-decoration: underline; }
.dev-hr { border: none; border-top: 1px solid rgba(255,255,255,.2); width: 60px; margin: 5px auto; }

/* ======= MAIN APP ======= */
.app-body { padding: 18px; min-height: 100vh; }
header {
    background: var(--primary); color: #fff; padding: 14px 22px; border-radius: var(--radius);
    display: flex; justify-content: space-between; align-items: center;
    margin-bottom: 20px; box-shadow: var(--shadow);
}
.hdr-title { font-size: 1.15rem; font-weight: 700; }
.hdr-links a {
    color: #fff; text-decoration: none; margin-right: 8px; padding: 5px 11px;
    border-radius: 7px; background: rgba(255,255,255,.18); font-size: .87rem; transition: background .3s;
}
.hdr-links a:hover { background: rgba(255,255,255,.32); }
.ctrl-panel {
    background: #fff; border-radius: var(--radius); padding: 22px; margin-bottom: 20px; box-shadow: var(--shadow);
}
.ctrl-panel h3 { font-size: 1.1rem; margin-bottom: 16px; border-bottom: 2px solid #eee; padding-bottom: 8px; }
.form-row { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 14px; align-items: flex-end; }
.form-cell { flex: 1 1 180px; }
.form-cell label { display: block; font-size: .85rem; font-weight: 600; color: #555; margin-bottom: 5px; }
.form-cell input, .form-cell select {
    width: 100%; padding: 10px 13px; border: 2px solid #e0e0e0; border-radius: 8px;
    font-size: .95rem; background: #fafafa; transition: border-color .3s;
}
.form-cell input:focus, .form-cell select:focus { outline: none; border-color: var(--primary); background: #fff; }
.color-pick { height: 44px; padding: 4px; cursor: pointer; }
.row-actions { display: flex; gap: 9px; flex-wrap: wrap; justify-content: flex-end; margin-top: 6px; }
.btn {
    padding: 9px 18px; border: none; border-radius: 8px; cursor: pointer;
    font-weight: 600; font-size: .9rem; transition: all .25s; display: inline-flex; align-items: center; gap: 5px;
}
.btn:hover { filter: brightness(1.1); transform: translateY(-1px); }
.btn-primary { background: var(--green);   color: #fff; }
.btn-danger  { background: var(--red);     color: #fff; }
.btn-warning { background: var(--orange);  color: #fff; }
.btn-info    { background: var(--primary); color: #fff; }
.btn-sm { padding: 5px 11px; font-size: .82rem; border-radius: 6px; }
.search-wrap { background: #fff; border-radius: var(--radius); padding: 14px 18px; margin-bottom: 20px; box-shadow: var(--shadow); position: relative; }
.search-wrap input {
    width: 100%; padding: 11px 16px; border: 2px solid #e0e0e0; border-radius: 10px;
    font-size: 1rem; background: #fafafa;
}
.search-wrap input:focus { outline: none; border-color: var(--primary); background: #fff; }
#searchResults {
    position: absolute; right: 18px; left: 18px; top: 62px;
    background: #fff; border: 1px solid #e0e0e0; border-radius: 10px;
    box-shadow: 0 8px 25px rgba(0,0,0,.12); z-index: 100; display: none; max-height: 350px; overflow-y: auto;
}
.s-item {
    padding: 11px 15px; cursor: pointer; border-bottom: 1px solid #f0f0f0;
    display: flex; justify-content: space-between; align-items: center; font-size: .9rem;
}
.s-item:hover { background: #f4f7ff; }
.s-badge { font-size: .75rem; background: var(--bg); border-radius: 6px; padding: 2px 8px; color: #666; }
#mainContent { }
.sec-block {
    border-radius: 18px; padding: 18px 20px; margin-bottom: 22px;
    box-shadow: var(--shadow); border: 2px solid rgba(255,255,255,.3); transition: transform .2s;
}
.sec-block:hover { transform: scale(1.005); }
.sec-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; }
.sec-title { color: #fff; font-size: 1.05rem; font-weight: 700; display: flex; align-items: center; gap: 7px; }
.links-grid { display: grid; grid-template-columns: repeat(auto-fill,minmax(170px,1fr)); gap: 10px; }
.link-card {
    background: rgba(255,255,255,.9); border-radius: 10px; padding: 11px 13px;
    display: flex; flex-direction: column; gap: 6px; transition: box-shadow .2s, transform .2s;
    cursor: pointer; position: relative;
}
.link-card:hover { box-shadow: 0 4px 15px rgba(0,0,0,.15); transform: translateY(-2px); }
.link-name { font-size: .88rem; font-weight: 700; color: var(--dark); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.link-url  { font-size: .75rem; color: #888; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.link-clicks { font-size: .72rem; color: #aaa; }
.link-actions { display: flex; gap: 5px; }
.empty-sec { color: rgba(255,255,255,.7); font-size: .88rem; text-align: center; padding: 14px; }

/* ======= MODAL ======= */
.modal {
    display: none; position: fixed; inset: 0;
    background: rgba(0,0,0,.5); z-index: 1000; align-items: center; justify-content: center;
}
.modal.active { display: flex; }
.modal-box {
    background: #fff; border-radius: 16px; padding: 28px 30px;
    width: 90%; max-width: 500px; max-height: 88vh; overflow-y: auto;
    box-shadow: 0 20px 60px rgba(0,0,0,.25);
}
.modal-box h3 { margin-bottom: 18px; font-size: 1.15rem; color: var(--primary); border-bottom: 2px solid #eee; padding-bottom: 10px; }
.modal-btns { display: flex; gap: 10px; justify-content: flex-end; margin-top: 18px; }

/* help modal */
.help-item { display: flex; gap: 13px; background: #f8f9fa; border-radius: 10px; padding: 13px; margin-bottom: 11px; border-right: 4px solid var(--primary); }
.help-item .hi  { font-size: 1.5rem; flex-shrink: 0; }
.help-item strong { display: block; color: var(--primary); font-size: .93rem; margin-bottom: 3px; }
.help-item p    { color: #555; font-size: .84rem; line-height: 1.55; margin: 0; }
.help-item em   { color: var(--green); font-style: normal; font-weight: 700; }

/* about modal */
.about-logo { text-align: center; font-size: 3rem; margin-bottom: 6px; }
.about-name { text-align: center; color: var(--primary); font-size: 1.2rem; margin-bottom: 8px; }
.about-desc { text-align: center; color: #555; font-size: .88rem; line-height: 1.6; margin-bottom: 16px; }
.badge-wrap { display: flex; flex-wrap: wrap; gap: 7px; justify-content: center; margin-bottom: 20px; }
.badge { background: #eef2ff; color: var(--primary); border: 1px solid #c5d0f0; border-radius: 20px; padding: 4px 12px; font-size: .8rem; font-weight: 600; }
.dev-card { display: flex; align-items: center; gap: 14px; background: linear-gradient(135deg,#f0f4ff,#e8f5e9); border-radius: 14px; padding: 16px 18px; border: 1px solid #d0daf5; }
.dev-card .da { font-size: 2.6rem; flex-shrink: 0; }
.dev-card .dl { font-size: .76rem; color: #888; }
.dev-card .dn { font-size: 1.05rem; font-weight: 700; color: var(--dark); margin: 3px 0; }
.dev-card .dp { display: inline-block; background: var(--primary); color: #fff; text-decoration: none; padding: 4px 14px; border-radius: 20px; font-size: .86rem; font-weight: 600; }
.dev-card .dp:hover { background: var(--primary-d); }

/* loading */
.loading { display: none; position: fixed; inset: 0; background: rgba(255,255,255,.6); z-index: 2000; align-items: center; justify-content: center; }
.loading.active { display: flex; }
.spinner { width: 46px; height: 46px; border: 5px solid #e0e0e0; border-top-color: var(--primary); border-radius: 50%; animation: spin .8s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }

/* toast */
#toast {
    position: fixed; bottom: 24px; left: 50%; transform: translateX(-50%) translateY(80px);
    background: #333; color: #fff; padding: 11px 24px; border-radius: 30px; font-size: .9rem;
    z-index: 3000; transition: transform .35s; white-space: nowrap;
}
#toast.show { transform: translateX(-50%) translateY(0); }
#toast.ok  { background: var(--green-d); }
#toast.err { background: var(--red); }

/* admin table */
.adm-table { width: 100%; border-collapse: collapse; margin-top: 14px; font-size: .87rem; }
.adm-table th { background: var(--primary); color: #fff; padding: 10px; text-align: center; }
.adm-table td { padding: 9px 10px; text-align: center; border-bottom: 1px solid #eee; }
.adm-table tr:hover td { background: #f7f9ff; }

@media(max-width:600px) {
    .hdr-title { font-size: .95rem; }
    .hdr-links a { padding: 4px 8px; font-size: .8rem; margin-right: 4px; }
    .links-grid { grid-template-columns: repeat(auto-fill,minmax(140px,1fr)); }
    .auth-box { padding: 24px 18px; }
    .service-card { padding: 18px 14px; }
}
</style>
<meta name="csrf-token" content="<?= h(csrfToken()) ?>">
<script>
(function(){var t=document.querySelector('meta[name="csrf-token"]').content;var f=window.fetch;window.fetch=function(u,o){o=o||{};if(((o.method||'GET')+'').toUpperCase()==='POST'){o.headers=Object.assign({},o.headers||{},{'X-CSRF-Token':t});}return f(u,o);};})();
</script>
</head>
<body>

<?php
// ==================== صفحة تسجيل الدخول ====================
if ($page === 'login'): ?>

<div class="auth-body">
  <div class="service-card">
    <h1>📌 مدير الاختصارات الشخصية</h1>
    <p>نظام متكامل لتنظيم روابطك وإدارة اختصاراتك الإلكترونية في مكان واحد</p>
    <div class="feat-grid">
      <div class="feat-item"><div class="fi">🗂️</div><div class="ft">تنظيم بالأقسام</div><div class="fd">رتّب روابطك في أقسام بألوان مميزة</div></div>
      <div class="feat-item"><div class="fi">🔍</div><div class="ft">بحث فوري</div><div class="fd">ابحث بين روابطك في لحظة</div></div>
      <div class="feat-item"><div class="fi">📊</div><div class="ft">إحصاء النقرات</div><div class="fd">تتبع أكثر روابطك استخداماً</div></div>
      <div class="feat-item"><div class="fi">💾</div><div class="ft">تصدير واستيراد</div><div class="fd">نسخ احتياطية بصيغة JSON</div></div>
      <div class="feat-item"><div class="fi">👤</div><div class="ft">حساب خاص</div><div class="fd">بياناتك لا يراها أحد سواك</div></div>
    </div>
  </div>

  <div class="auth-box">
    <h2>🔐 تسجيل الدخول</h2>
    <div id="loginMsg"></div>
    <div class="form-group"><label>اسم المستخدم أو البريد</label><input type="text" id="lUser" placeholder="اسم المستخدم أو البريد" autofocus></div>
    <div class="form-group"><label>كلمة المرور</label><input type="password" id="lPass" placeholder="كلمة المرور"></div>
    <button class="btn-full btn-blue" onclick="doLogin()">دخول ←</button>
    <div class="auth-links"><a href="?page=register">ليس لديك حساب؟ سجّل الآن</a></div>
  </div>

  <div class="dev-footer">
    <div>تم التطوير بواسطة</div>
    <div><strong>سلطان حمود الحجري</strong></div>
    <hr class="dev-hr">
    <div>للتواصل: <a href="tel:95633155">95633155</a></div>
  </div>
</div>

<script>
function doLogin() {
    const u = document.getElementById('lUser').value.trim();
    const p = document.getElementById('lPass').value;
    const msg = document.getElementById('loginMsg');
    msg.innerHTML = '';
    if (!u || !p) { msg.innerHTML = '<div class="auth-msg err">الرجاء إدخال اسم المستخدم وكلمة المرور</div>'; return; }
    const fd = new FormData();
    fd.append('action','login_submit'); fd.append('username',u); fd.append('password',p);
    fetch('', {method:'POST', body: fd})
    .then(r=>r.json()).then(d=>{
        if (d.success) { window.location = d.redirect; }
        else { msg.innerHTML = '<div class="auth-msg err">'+d.message+'</div>'; }
    }).catch(()=>{ msg.innerHTML = '<div class="auth-msg err">خطأ في الاتصال</div>'; });
}
document.addEventListener('keydown', e => { if (e.key === 'Enter') doLogin(); });
</script>

<?php
// ==================== صفحة التسجيل ====================
elseif ($page === 'register'): ?>

<div class="auth-body">
  <div class="service-card">
    <h1>🚀 انضم إلى مدير الاختصارات</h1>
    <p>سجّل حسابك المجاني وابدأ تنظيم روابطك بذكاء وسهولة</p>
    <div class="feat-grid">
      <div class="feat-item"><div class="fi">📝</div><div class="ft"><span class="step">1</span> أنشئ حسابك</div><div class="fd">اسم مستخدم وبريد وكلمة مرور</div></div>
      <div class="feat-item"><div class="fi">🗂️</div><div class="ft"><span class="step">2</span> أضف أقسامك</div><div class="fd">نظّم روابطك في أقسام ملونة</div></div>
      <div class="feat-item"><div class="fi">🔗</div><div class="ft"><span class="step">3</span> أضف روابطك</div><div class="fd">أضف أي رابط في القسم المناسب</div></div>
      <div class="feat-item"><div class="fi">⚡</div><div class="ft"><span class="step">4</span> وصول سريع</div><div class="fd">افتح أي موقع بنقرة واحدة</div></div>
      <div class="feat-item"><div class="fi">💾</div><div class="ft"><span class="step">5</span> احتفظ ببياناتك</div><div class="fd">صدّر واستورد متى شئت</div></div>
    </div>
  </div>

  <div class="auth-box">
    <h2 class="green">📝 تسجيل مستخدم جديد</h2>
    <div id="regMsg"></div>
    <div class="form-group"><label>اسم المستخدم</label><input type="text" id="rUser" class="green-focus" placeholder="اسم المستخدم"></div>
    <div class="form-group"><label>البريد الإلكتروني</label><input type="email" id="rEmail" class="green-focus" placeholder="example@mail.com"></div>
    <div class="form-group"><label>كلمة المرور (6 أحرف على الأقل)</label><input type="password" id="rPass" class="green-focus" placeholder="كلمة المرور"></div>
    <div class="form-group"><label>تأكيد كلمة المرور</label><input type="password" id="rConf" class="green-focus" placeholder="أعد كلمة المرور"></div>
    <button class="btn-full btn-green" onclick="doRegister()">إنشاء الحساب ←</button>
    <div class="auth-links"><a href="?page=login">لديك حساب؟ سجّل دخول</a></div>
  </div>

  <div class="dev-footer">
    <div>تم التطوير بواسطة</div>
    <div><strong>سلطان حمود الحجري</strong></div>
    <hr class="dev-hr">
    <div>للتواصل: <a href="tel:95633155">95633155</a></div>
  </div>
</div>

<script>
function doRegister() {
    const u = document.getElementById('rUser').value.trim();
    const e = document.getElementById('rEmail').value.trim();
    const p = document.getElementById('rPass').value;
    const c = document.getElementById('rConf').value;
    const msg = document.getElementById('regMsg');
    msg.innerHTML = '';
    const fd = new FormData();
    fd.append('action','register_submit'); fd.append('username',u);
    fd.append('email',e); fd.append('password',p); fd.append('confirm_password',c);
    fetch('', {method:'POST', body: fd})
    .then(r=>r.json()).then(d=>{
        if (d.success) { msg.innerHTML = '<div class="auth-msg ok">'+d.message+'</div>'; }
        else           { msg.innerHTML = '<div class="auth-msg err">'+d.message+'</div>'; }
    }).catch(()=>{ msg.innerHTML = '<div class="auth-msg err">خطأ في الاتصال</div>'; });
}
document.addEventListener('keydown', e => { if (e.key === 'Enter') doRegister(); });
</script>

<?php
// ==================== صفحة الإدارة ====================
elseif ($page === 'admin' && isAdmin()): ?>

<div class="app-body">
<header>
  <div class="hdr-title">⚙️ لوحة الإدارة</div>
  <div class="hdr-links">
    <a href="?page=home">🏠 الرئيسية</a>
    <a href="#" onclick="doLogout()">🚪 خروج</a>
  </div>
</header>

<div class="ctrl-panel">
  <h3>🔑 الرمز السري للتسجيل</h3>
  <div class="form-row">
    <div class="form-cell"><label>الرمز السري</label><input type="text" id="secretCode" placeholder="الرمز السري"></div>
    <div><button class="btn btn-primary" onclick="updateSecret()">💾 تحديث الرمز</button></div>
  </div>
  <div id="adminMsg"></div>
</div>

<div class="ctrl-panel">
  <h3>👥 إدارة المستخدمين</h3>
  <div id="usersTable">جارٍ التحميل...</div>
</div>

<div style="text-align:center;padding:14px;color:#888;font-size:.82rem;">
  تم التطوير بواسطة <strong>سلطان حمود الحجري</strong> | 📞 95633155
</div>
</div>

<div id="toast"></div>
<div class="loading" id="loading"><div class="spinner"></div></div>

<script>
const loading = document.getElementById('loading');
const toast   = document.getElementById('toast');

function showLoading(){ loading.classList.add('active'); }
function hideLoading(){ loading.classList.remove('active'); }
function showToast(msg, type='ok'){
    toast.textContent = msg; toast.className = 'show ' + type;
    setTimeout(()=> toast.className = '', 3000);
}
function doLogout(){
    const fd = new FormData(); fd.append('action','logout');
    fetch('',{method:'POST',body:fd}).then(r=>r.json()).then(d=>{ window.location = d.redirect; });
}
function updateSecret(){
    const code = document.getElementById('secretCode').value.trim();
    const fd = new FormData(); fd.append('action','admin_update_secret'); fd.append('secret_code',code);
    fetch('',{method:'POST',body:fd}).then(r=>r.json()).then(d=>{
        showToast(d.message, d.success ? 'ok' : 'err');
    });
}
function loadUsers(){
    showLoading();
    const fd = new FormData(); fd.append('action','admin_get_users');
    fetch('',{method:'POST',body:fd}).then(r=>r.json()).then(d=>{
        hideLoading();
        if (!d.success) return;
        document.getElementById('secretCode').value = d.secret || '';
        let html = '<table class="adm-table"><thead><tr><th>ID</th><th>المستخدم</th><th>البريد</th><th>الدور</th><th>نشط</th><th>تاريخ التسجيل</th><th>إجراءات</th></tr></thead><tbody>';
        d.users.forEach(u=>{
            html += `<tr>
                <td>${u.id}</td>
                <td>${u.username}</td>
                <td>${u.email}</td>
                <td>${u.role}</td>
                <td>${u.is_active ? '✅' : '❌'}</td>
                <td>${u.created_at || '-'}</td>
                <td>
                    <button class="btn btn-sm ${u.is_active ? 'btn-danger' : 'btn-primary'}" onclick="toggleUser(${u.id})">${u.is_active ? 'تعطيل' : 'تفعيل'}</button>
                    <button class="btn btn-sm btn-warning" onclick="resetPass(${u.id})">إعادة تعيين</button>
                    <?php if(true): ?>${u.id != <?php echo uid(); ?> ? `<button class="btn btn-sm btn-danger" onclick="deleteUser(${u.id})">حذف</button>` : ''}<?php endif; ?>
                </td>
            </tr>`;
        });
        html += '</tbody></table>';
        document.getElementById('usersTable').innerHTML = html;
    });
}
function toggleUser(id){
    const fd = new FormData(); fd.append('action','admin_toggle_user'); fd.append('user_id',id);
    fetch('',{method:'POST',body:fd}).then(r=>r.json()).then(d=>{ showToast(d.message, d.success?'ok':'err'); loadUsers(); });
}
function resetPass(id){
    if (!confirm('إعادة تعيين كلمة المرور إلى 123456؟')) return;
    const fd = new FormData(); fd.append('action','admin_reset_password'); fd.append('user_id',id);
    fetch('',{method:'POST',body:fd}).then(r=>r.json()).then(d=>{ showToast(d.message, d.success?'ok':'err'); });
}
function deleteUser(id){
    if (!confirm('هل أنت متأكد من حذف هذا المستخدم؟')) return;
    const fd = new FormData(); fd.append('action','admin_delete_user'); fd.append('user_id',id);
    fetch('',{method:'POST',body:fd}).then(r=>r.json()).then(d=>{ showToast(d.message, d.success?'ok':'err'); loadUsers(); });
}
loadUsers();
</script>

<?php
// ==================== الصفحة الرئيسية ====================
else: ?>

<div class="app-body">
<header>
  <div class="hdr-title">📌 مدير اختصاراتي — مرحباً <?php echo h(uname()); ?></div>
  <div class="hdr-links">
    <?php if(isAdmin()): ?><a href="?page=admin">⚙️ الإدارة</a><?php endif; ?>
    <a href="#" onclick="openModal('helpModal')">❓ مساعدة</a>
    <a href="#" onclick="openModal('aboutModal')">ℹ️ عن النظام</a>
    <a href="#" onclick="doLogout()">🚪 خروج</a>
  </div>
</header>

<!-- لوحة التحكم -->
<div class="ctrl-panel">
  <h3>⚙️ لوحة التحكم</h3>

  <!-- إضافة قسم -->
  <div class="form-row">
    <div class="form-cell">
      <label>اسم القسم الجديد</label>
      <input type="text" id="secName" placeholder="مثال: وزارة العمل" autocomplete="off">
    </div>
    <div class="form-cell" style="max-width:100px;">
      <label>اللون</label>
      <input type="color" id="secColor" class="color-pick" value="#3b5998">
    </div>
    <div style="align-self:flex-end;">
      <button class="btn btn-primary" onclick="addSection()">➕ إضافة قسم</button>
    </div>
  </div>

  <!-- إضافة رابط -->
  <div class="form-row">
    <div class="form-cell">
      <label>القسم</label>
      <select id="linkSec"><option value="">-- اختر القسم --</option></select>
    </div>
    <div class="form-cell">
      <label>اسم الموقع</label>
      <input type="text" id="linkName" placeholder="مثال: منصة سند">
    </div>
    <div class="form-cell">
      <label>الرابط</label>
      <input type="text" id="linkUrl" placeholder="https://...">
    </div>
    <div style="align-self:flex-end;">
      <button class="btn btn-primary" onclick="addLink()">➕ إضافة رابط</button>
    </div>
  </div>

  <!-- تصدير واستيراد -->
  <div class="row-actions">
    <button class="btn btn-warning" onclick="exportData()">📥 تصدير بياناتي</button>
    <button class="btn btn-warning" onclick="document.getElementById('importFile').click()">📤 استيراد بياناتي</button>
    <input type="file" id="importFile" accept=".json" style="display:none" onchange="importData(this)">
  </div>
</div>

<!-- البحث -->
<div class="search-wrap">
  <input type="text" id="searchInput" placeholder="🔍 ابحث في روابطك..." autocomplete="off" oninput="doSearch(this.value)">
  <div id="searchResults"></div>
</div>

<!-- المحتوى الرئيسي -->
<div id="mainContent"></div>

<!-- مودال تعديل الرابط -->
<div id="editModal" class="modal">
  <div class="modal-box">
    <h3>✏️ تعديل الرابط</h3>
    <input type="hidden" id="editLinkId">
    <div class="form-group"><label>اسم الموقع</label><input type="text" id="editLinkName"></div>
    <div class="form-group"><label>الرابط</label><input type="text" id="editLinkUrl"></div>
    <div class="modal-btns">
      <button class="btn btn-primary" onclick="saveEdit()">💾 حفظ</button>
      <button class="btn btn-danger"  onclick="closeModal('editModal')">إلغاء</button>
    </div>
  </div>
</div>

<!-- مودال المساعدة -->
<div id="helpModal" class="modal">
  <div class="modal-box">
    <h3>❓ دليل استخدام النظام</h3>
    <div class="help-item"><div class="hi">🗂️</div><div><strong>إضافة قسم جديد</strong><p>اكتب اسم القسم، اختر اللون، ثم اضغط <em>➕ إضافة قسم</em>. يظهر القسم فوراً في الصفحة.</p></div></div>
    <div class="help-item"><div class="hi">🔗</div><div><strong>إضافة رابط</strong><p>اختر القسم من القائمة، أدخل اسم الموقع والرابط، ثم اضغط <em>➕ إضافة رابط</em>. يكفي كتابة الاسم بدون https.</p></div></div>
    <div class="help-item"><div class="hi">✏️</div><div><strong>تعديل رابط</strong><p>اضغط زر <em>✏️</em> بجانب الرابط لتعديل اسمه أو عنوانه.</p></div></div>
    <div class="help-item"><div class="hi">🗑️</div><div><strong>حذف رابط أو قسم</strong><p>اضغط زر <em>🗑️</em> بجانب الرابط لحذفه، أو زر <em>حذف القسم</em> في رأس القسم لحذف القسم كاملاً مع روابطه.</p></div></div>
    <div class="help-item"><div class="hi">🔍</div><div><strong>البحث الفوري</strong><p>اكتب في حقل البحث للبحث في أسماء الروابط والمواقع والأقسام. النتائج تظهر تلقائياً.</p></div></div>
    <div class="help-item"><div class="hi">📊</div><div><strong>عداد النقرات</strong><p>كل نقرة على رابط تُسجَّل تلقائياً ويظهر العداد بجانب الرابط.</p></div></div>
    <div class="help-item"><div class="hi">💾</div><div><strong>تصدير / استيراد</strong><p>اضغط <em>📥 تصدير بياناتي</em> لتحميل نسخة من بياناتك. لاستعادتها اضغط <em>📤 استيراد بياناتي</em>. تنبيه: الاستيراد يستبدل بياناتك الحالية.</p></div></div>
    <div class="modal-btns"><button class="btn btn-primary" onclick="closeModal('helpModal')">✅ فهمت، شكراً</button></div>
  </div>
</div>

<!-- مودال عن النظام -->
<div id="aboutModal" class="modal">
  <div class="modal-box">
    <h3>ℹ️ عن النظام</h3>
    <div class="about-logo">📌</div>
    <h4 class="about-name">مدير الاختصارات الشخصية</h4>
    <p class="about-desc">نظام متكامل لتنظيم الروابط الإلكترونية وإدارة الاختصارات الشخصية بشكل سهل وسريع، مع دعم كامل للغة العربية.</p>
    <div class="badge-wrap">
      <span class="badge">🗂️ أقسام مخصصة</span>
      <span class="badge">🔍 بحث فوري</span>
      <span class="badge">📊 إحصاء النقرات</span>
      <span class="badge">💾 تصدير / استيراد</span>
      <span class="badge">👤 حسابات مستقلة</span>
      <span class="badge">🛡️ آمن بالكامل</span>
    </div>
    <div class="dev-card">
      <div class="da">👨‍💻</div>
      <div>
        <div class="dl">تم التطوير بواسطة</div>
        <div class="dn">سلطان حمود الحجري</div>
        <a href="tel:95633155" class="dp">📞 95633155</a>
      </div>
    </div>
    <div class="modal-btns"><button class="btn btn-info" onclick="closeModal('aboutModal')">إغلاق</button></div>
  </div>
</div>

<div id="toast"></div>
<div class="loading" id="loading"><div class="spinner"></div></div>

<script>
(function(){
    const loading = document.getElementById('loading');
    const toast   = document.getElementById('toast');
    const mainContent = document.getElementById('mainContent');
    const secSelect   = document.getElementById('linkSec');

    // ===== مساعدات =====
    function showLoading(){ loading.classList.add('active'); }
    function hideLoading(){ loading.classList.remove('active'); }

    function showToast(msg, type='ok'){
        toast.textContent = msg;
        toast.className = 'show ' + type;
        setTimeout(()=> toast.className = '', 3000);
    }

    function esc(s){ const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }

    function api(action, body, method='POST'){
        const fd = new FormData();
        fd.append('action', action);
        if (body) Object.entries(body).forEach(([k,v]) => fd.append(k,v));
        return fetch('', {method, body: fd}).then(r=>r.json());
    }

    function apiJSON(action, data){
        return fetch('?action='+action, {
            method: 'POST',
            headers: {'Content-Type':'application/json'},
            body: JSON.stringify(data)
        }).then(r=>r.json());
    }

    // ===== مودال =====
    window.openModal  = id => document.getElementById(id).classList.add('active');
    window.closeModal = id => document.getElementById(id).classList.remove('active');
    document.querySelectorAll('.modal').forEach(m=>{
        m.addEventListener('click', e => { if(e.target === m) m.classList.remove('active'); });
    });

    // ===== تسجيل الخروج =====
    window.doLogout = function(){
        api('logout').then(d=>{ window.location = d.redirect || '?page=login'; });
    };

    // ===== تحميل البيانات =====
    function loadData(){
        showLoading();
        api('get_data').then(d=>{
            hideLoading();
            if (!d.success){ showToast(d.message,'err'); return; }
            render(d.data);
        }).catch(()=>{ hideLoading(); showToast('خطأ في التحميل','err'); });
    }

    // ===== رندر الأقسام =====
    function render(sections){
        // تحديث القائمة
        secSelect.innerHTML = '<option value="">-- اختر القسم --</option>';
        sections.forEach(s => {
            const o = document.createElement('option');
            o.value = s.id; o.textContent = s.name;
            secSelect.appendChild(o);
        });

        mainContent.innerHTML = '';
        if (!sections.length){
            mainContent.innerHTML = '<div style="text-align:center;color:#aaa;padding:40px;font-size:1rem;">لا توجد أقسام بعد. أضف قسمك الأول !</div>';
            return;
        }

        sections.forEach(sec => {
            const div = document.createElement('div');
            div.className = 'sec-block';
            div.style.background = sec.color;
            div.dataset.id = sec.id;

            let linksHtml = '';
            if (sec.links && sec.links.length){
                sec.links.forEach(lnk => {
                    linksHtml += `
                    <div class="link-card" id="lc${lnk.id}">
                        <div class="link-name" title="${esc(lnk.name)}">${esc(lnk.name)}</div>
                        <div class="link-url"  title="${esc(lnk.url)}">${esc(lnk.url)}</div>
                        <div class="link-clicks">🖱️ ${lnk.clicks || 0} نقرة</div>
                        <div class="link-actions">
                            <button class="btn btn-sm btn-info"   onclick="editLink(${lnk.id},'${esc(lnk.name)}','${esc(lnk.url)}')">✏️</button>
                            <button class="btn btn-sm btn-danger" onclick="delLink(${lnk.id},this)">🗑️</button>
                        </div>
                    </div>`;
                });
            } else {
                linksHtml = '<div class="empty-sec">لا توجد روابط — أضف رابطك الأول !</div>';
            }

            div.innerHTML = `
            <div class="sec-header">
                <div class="sec-title">📁 ${esc(sec.name)} <span style="font-size:.8rem;opacity:.8;">(${sec.links ? sec.links.length : 0})</span></div>
                <button class="btn btn-sm btn-danger" onclick="delSection(${sec.id},this)">🗑️ حذف القسم</button>
            </div>
            <div class="links-grid">${linksHtml}</div>`;

            // فتح الروابط بالنقر على البطاقة (ليس الأزرار)
            div.querySelectorAll('.link-card').forEach(card => {
                card.addEventListener('click', function(e){
                    if (e.target.closest('.link-actions')) return;
                    const lid = this.id.replace('lc','');
                    const url = this.querySelector('.link-url').title;
                    window.open(url, '_blank');
                    regClick(lid);
                });
            });

            mainContent.appendChild(div);
        });
    }

    // ===== إضافة قسم =====
    window.addSection = function(){
        const name  = document.getElementById('secName').value.trim();
        const color = document.getElementById('secColor').value;
        if (!name){ showToast('الرجاء إدخال اسم القسم','err'); return; }
        showLoading();
        apiJSON('add_section', {name, color}).then(d=>{
            hideLoading();
            showToast(d.message, d.success?'ok':'err');
            if (d.success){ document.getElementById('secName').value=''; loadData(); }
        });
    };

    // ===== حذف قسم =====
    window.delSection = function(id, btn){
        if (!confirm('سيتم حذف القسم وجميع روابطه. هل أنت متأكد؟')) return;
        showLoading();
        apiJSON('delete_section', {section_id: id}).then(d=>{
            hideLoading();
            showToast(d.message, d.success?'ok':'err');
            if (d.success) loadData();
        });
    };

    // ===== إضافة رابط =====
    window.addLink = function(){
        const sid  = document.getElementById('linkSec').value;
        const name = document.getElementById('linkName').value.trim();
        const url  = document.getElementById('linkUrl').value.trim();
        if (!sid)  { showToast('الرجاء اختيار القسم','err'); return; }
        if (!name) { showToast('الرجاء إدخال اسم الموقع','err'); return; }
        if (!url)  { showToast('الرجاء إدخال الرابط','err'); return; }
        showLoading();
        apiJSON('add_link', {section_id: sid, name, url}).then(d=>{
            hideLoading();
            showToast(d.message, d.success?'ok':'err');
            if (d.success){ document.getElementById('linkName').value=''; document.getElementById('linkUrl').value=''; loadData(); }
        });
    };

    // ===== حذف رابط =====
    window.delLink = function(id, btn){
        if (!confirm('هل تريد حذف هذا الرابط؟')) return;
        showLoading();
        apiJSON('delete_link', {link_id: id}).then(d=>{
            hideLoading();
            showToast(d.message, d.success?'ok':'err');
            if (d.success) { const c = document.getElementById('lc'+id); if(c) c.remove(); }
        });
    };

    // ===== تعديل رابط =====
    window.editLink = function(id, name, url){
        document.getElementById('editLinkId').value   = id;
        document.getElementById('editLinkName').value = name;
        document.getElementById('editLinkUrl').value  = url;
        openModal('editModal');
    };
    window.saveEdit = function(){
        const id   = document.getElementById('editLinkId').value;
        const name = document.getElementById('editLinkName').value.trim();
        const url  = document.getElementById('editLinkUrl').value.trim();
        if (!name){ showToast('الرجاء إدخال الاسم','err'); return; }
        if (!url) { showToast('الرجاء إدخال الرابط','err'); return; }
        showLoading();
        apiJSON('update_link', {link_id: id, name, url}).then(d=>{
            hideLoading();
            showToast(d.message, d.success?'ok':'err');
            if (d.success){ closeModal('editModal'); loadData(); }
        });
    };

    // ===== تسجيل نقرة =====
    function regClick(lid){
        const fd = new FormData(); fd.append('action','click'); fd.append('link_id',lid);
        fetch('',{method:'POST',body:fd});
    }

    // ===== بحث =====
    const searchResults = document.getElementById('searchResults');
    window.doSearch = function(q){
        if (q.length < 2){ searchResults.style.display='none'; return; }
        fetch('?action=search&q='+encodeURIComponent(q))
        .then(r=>r.json()).then(d=>{
            if (!d.success || !d.data.length){ searchResults.style.display='none'; return; }
            let html = '';
            d.data.forEach(item=>{
                html += `<div class="s-item" onclick="window.open('${esc(item.url)}','_blank'); regClick(${item.link_id});">
                    <span>${esc(item.link_name)}</span>
                    <span class="s-badge">${esc(item.section_name)}</span>
                </div>`;
            });
            searchResults.innerHTML = html;
            searchResults.style.display = 'block';
        });
    };
    document.addEventListener('click', e=>{
        const si = document.getElementById('searchInput');
        if (!si.contains(e.target) && !searchResults.contains(e.target))
            searchResults.style.display='none';
    });

    // ===== تصدير =====
    window.exportData = function(){
        showLoading();
        api('export').then(d=>{
            hideLoading();
            if (!d.success){ showToast(d.message,'err'); return; }
            const blob = new Blob([JSON.stringify(d.data, null, 2)], {type:'application/json'});
            const a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = 'shortcuts_backup_' + new Date().toISOString().slice(0,10) + '.json';
            a.click();
            showToast('تم تصدير البيانات بنجاح');
        });
    };

    // ===== استيراد =====
    window.importData = function(input){
        const file = input.files[0];
        if (!file) return;
        if (!confirm('سيتم استبدال جميع بياناتك الحالية بالبيانات المستوردة. متأكد؟')){ input.value=''; return; }
        const reader = new FileReader();
        reader.onload = function(e){
            try {
                const data = JSON.parse(e.target.result);
                showLoading();
                fetch('?action=import', {
                    method:'POST',
                    headers:{'Content-Type':'application/json'},
                    body: JSON.stringify({data})
                }).then(r=>r.json()).then(d=>{
                    hideLoading();
                    showToast(d.message, d.success?'ok':'err');
                    if (d.success) loadData();
                    input.value='';
                });
            } catch(ex){ showToast('الملف غير صالح','err'); input.value=''; }
        };
        reader.readAsText(file);
    };

    // ===== بدء التطبيق =====
    loadData();
})();
</script>
</div>

<?php endif; ?>

</body>
</html>