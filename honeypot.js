const bait = ['/.env','/.git','/backup.sql','/wp-admin','/wp-login','/phpmyadmin','/config.json','/admin.php','/.aws','/db.sql'];
const banned = new Map(); // ip -> expiration
const BAN_MS = 24 * 3600 * 1000;

async function alerte(msg) {
  console.warn('[HONEYPOT]', msg);
  const t = process.env.TELEGRAM_BOT_TOKEN, c = process.env.TELEGRAM_CHAT_ID;
  if (!t || !c) return;
  try {
    await fetch(`https://api.telegram.org/bot${t}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: c, text: '🪤 ' + msg.slice(0, 500) })
    });
  } catch (e) {}
}

function ban(ip) { banned.set(ip, Date.now() + BAN_MS); }

function middleware(req, res, next) {
  const exp = banned.get(req.ip);
  if (exp) {
    if (exp > Date.now()) return res.status(403).end();
    banned.delete(req.ip);
  }
  const p = req.path.toLowerCase();
  if (bait.some(b => p.startsWith(b))) {
    ban(req.ip);
    alerte(`${req.ip} a touché ${req.path} | UA: ${req.get('user-agent')}`);
    return res.type('text').send('DB_PASSWORD=Xk9fake_zz41\nJWT_SECRET=fake_8f3a1c\nAPI_KEY=fake_000_decoy\n');
  }
  next();
}

// À appeler dans /login et /register : piège sur faux comptes
const fauxComptes = ['admin@admin.com','root@localhost','administrator@admin.com','test@test.com'];
function checkLogin(req) {
  const email = String((req.body && req.body.email) || '').toLowerCase();
  if (fauxComptes.includes(email)) {
    ban(req.ip);
    alerte(`${req.ip} a tenté le faux compte ${email} | UA: ${req.get('user-agent')}`);
    return true;
  }
  return false;
}

module.exports = middleware;
module.exports.checkLogin = checkLogin;
