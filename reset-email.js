// Minimal SMTP-over-TLS sender for online password reset codes.
// Uses Node's built-in tls module (no extra dependency) and a Gmail App
// Password supplied via RESET_MAIL_PASSWORD (or COMPANY_RESET_MAIL_PASSWORD).

const tls = require('tls');
const net = require('net');

function mailConfig() {
  const password = process.env.RESET_MAIL_PASSWORD || process.env.COMPANY_RESET_MAIL_PASSWORD || '';
  const user = process.env.RESET_MAIL_USER || process.env.COMPANY_EMAIL || 'crownandgroveoff@gmail.com';
  const host = process.env.RESET_MAIL_HOST || 'smtp.gmail.com';
  const port = Number(process.env.RESET_MAIL_PORT || 465);
  const secure = process.env.RESET_MAIL_SECURE !== '0';
  return { host, port, user, password, secure };
}

function isEmailResetConfigured() {
  return !!mailConfig().password;
}

function sendMail({ to, subject, text }) {
  return new Promise((resolve, reject) => {
    const cfg = mailConfig();
    if (!cfg.password) return reject(new Error('Email reset is not configured'));
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(to || ''))) {
      return reject(new Error('Invalid recipient address'));
    }
    const socket = cfg.secure
      ? tls.connect({ host: cfg.host, port: cfg.port, servername: cfg.host })
      : net.connect({ host: cfg.host, port: cfg.port });
    socket.setEncoding('utf8');

    let buffer = '';
    let step = 0;
    let done = false;
    function finish(err) {
      if (done) return;
      done = true;
      socket.destroy();
      if (err) reject(err); else resolve();
    }
    function send(line) { socket.write(line + '\r\n'); }
    function sendMessage() {
      const message = [
        'From: ' + cfg.user,
        'To: ' + to,
        'Subject: ' + subject,
        'Date: ' + new Date().toUTCString(),
        'MIME-Version: 1.0',
        'Content-Type: text/plain; charset=UTF-8',
        '',
        String(text || '').replace(/\r?\n/g, '\r\n')
      ].join('\r\n');
      // RFC 5321 dot-stuffing
      socket.write(message.replace(/\r\n\./g, '\r\n..') + '\r\n.\r\n');
    }
    function handleLine(line) {
      const code = Number(line.slice(0, 3));
      if (code >= 400) return finish(new Error('SMTP error: ' + line));
      // Multi-line replies (EHLO etc.) end with a space after the status code.
      if (line[3] === '-') return;
      switch (step) {
        case 0: step = 1; send('EHLO lorraine-traders-pos'); break;
        case 1:
          step = 2;
          send('AUTH PLAIN ' + Buffer.from('\0' + cfg.user + '\0' + cfg.password).toString('base64'));
          break;
        case 2: step = 3; send('MAIL FROM:<' + cfg.user + '>'); break;
        case 3: step = 4; send('RCPT TO:<' + to + '>'); break;
        case 4: step = 5; send('DATA'); break;
        case 5: step = 6; sendMessage(); break;
        case 6: step = 7; send('QUIT'); break;
        case 7: finish(); break;
        default: finish();
      }
    }
    socket.setTimeout(20000, () => finish(new Error('SMTP timeout')));
    socket.on('error', finish);
    socket.on('close', () => { if (!done) finish(new Error('SMTP connection closed unexpectedly')); });
    socket.on('data', chunk => {
      buffer += chunk;
      let idx;
      while (!done && (idx = buffer.indexOf('\r\n')) !== -1) {
        const line = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        handleLine(line);
      }
    });
  });
}

function sendResetCodeEmail({ to, code, username, expiresMinutes = 10 }) {
  return sendMail({
    to,
    subject: 'Lorraine Traders — Password reset code',
    text: [
      'Hello ' + (username || ''),
      '',
      'Your password reset code is: ' + code,
      '',
      'Enter this code on the Lorraine Traders login screen along with your new password.',
      'The code expires in ' + expiresMinutes + ' minutes.',
      '',
      'If you did not request this, ignore this email.',
      '',
      'Powered by Crown and Grove'
    ].join('\n')
  });
}

module.exports = { isEmailResetConfigured, sendMail, sendResetCodeEmail };
