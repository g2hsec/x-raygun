/* 호출의 값과 통신 내용에서 원문 그대로 드러난 비밀값과 개인정보의 구간.
   후킹과 트래픽 자료에는 서버가 정한 구간이 없어 화면에서 찾음. 보는 순서는 xraygun/exposure.py 와 같음: 이름이 뜻하는 값, 이름=값, 값 자체의 모양.
   판정에는 쓰지 않고 노란 표시에만 사용. 판정은 서버가 함 */
const LIMIT = 256 * 1024;                               // 글 하나에서 살펴보는 글자 수
const HIDDEN = /<(?:masked|marker|private|binary|number|real)\b[^>]*>|\*{3,}|^(?:sha256[:/]|len=\d)/i;      // 가린 값과 스크립트가 원문 대신 적는 해시, 길이
const BLANK = /^(?:null|nil|none|undefined|true|false|n\/a|string|\?+|-+|x+|\d{1,3})$/i;
const HASHED = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{56}|[0-9a-f]{64}|[0-9a-f]{128}|\$2[aby]\$.{50,}|\$argon2.+)$/i;
const SCHEME = /^\s*(?:bearer|basic|token|digest)\s+(?=\S)/i;

/* 이름의 끝 낱말로 뜻을 봄: user_pw, accessToken, X-Api-Key */
const PASSWORD = /(?:^| )(?:password|passwd|pwd|pw|passcode|passphrase|user ?pass)$|비밀번호|암호$/;
const SECRET = /(?:^| )(?:token|jwt|bearer|secret|credentials?|authorization|(?:api|secret|private|access|encryption|encrypt|master|aes|hmac|signing|signature|auth) ?key|apikey|[a-z]+token)$|인증키|토큰$/;
const CODE = /(?:^| )(?:pin|otp|cvc|cvv|(?:auth|verification|security|sms) (?:code|number))$|인증번호/;
const SESSION = /(?:^| )(?:session|session ?id|jsessionid|phpsessid|asp ?net ?session ?id|sid|cookie|auth)$/;
const NOT_VALUE = /(?:^| )(?:public|masked|next|page|sync|cache)(?: |$)/;
/* 암호화·해시 이름에도 읽을 수 있는 값을 적는 일이 있음 (enc_pin=123456). 암호문·해시, 알고리즘 이름, 설정(cost=12)과 걸린 시간, 낱말은 칠하지 않음 */
const SEALED = /(?:^| )(?:encrypted|encrypt|enc|hashed|hash|digest|md|sha|sealed|salted)(?= |$)|(?:암호화|해시)(?:된|한|값)?/g;
const CLOSED = /^(?:[0-9a-f]{16,}|-\d{4,}|[A-Za-z0-9+/]{6,}={1,2}|[\w+/=:.$,-]{28,}|[a-z_][\w.-]{0,30}(?:=[^=].*|\(.*)|[A-Z]{2,}(?:_[A-Z]{2,})+_\d{1,3}|[\x7e+<(]*\d+(?:[.,]\d+)?(?:%|[mnu]?s|sec|bits?|bytes?)[)!.]*|0x[0-9a-f]{1,16}|enc\[.*)$/i, ENDS_SEALED = /(?:^| )(?:encrypted|enc|hashed|hash|digest|md|sha)$|(?:암호화|해시)(?:된|한|값)?$/;
const ALGORITHM = /^(?:pbkdf|argon|[bs]?crypt|hmac|sha|shake|md|aes|aria|seed|desede|des|rsa|ec(?:dsa|ies|dh)?|rc|blowfish|x?chacha|poly|gcm|cbc|ecb|ctr|oaep|pkcs|(?:no)?padding|ntlmv?|with|and|id|salt(?:ed)?|[bdikpxv])+$/;
const SIZES = /^(?:[1-8]|16|20|32|64|128|160|192|224|256|320|384|448|512|1024|1305|2048|3072|4096)$/;
/* 사람이 정하거나 서버가 발급한 값의 이름. token 하나만 적은 이름의 해시(token_hash)는 자격증명인지 알 수 없음 */
const ISSUED = /(?:^| )(?:(?:access|refresh|auth|api|secret|private|client|user) ?(?:token|key|secret)|secret|credentials?)$/;
const PERSONAL = [
  [/(?:^| )(?:phone|mobile|tel|telephone|cellphone|phone ?(?:number|no|num)|mobile ?(?:number|no))$|전화번호|휴대폰/, /^\+?\d[\d .()-]{7,}$/],
  [/(?:^| )(?:birth|birthday|birthdate|birth ?date|date of birth|dob)$|생년월일/, /^(?:19|20)?\d{2}[-./]?\d{2}[-./]?\d{2}$/],
  [/(?:^| )(?:ssn|rrn|jumin|resident ?(?:number|no))$|주민등록번호/, /^\d{6}-?\d{1,7}$/],
  [/(?:^| )card ?(?:number|no|num)$|카드번호/, /^(?:\d[ -]?){12,19}$/],
  [/(?:^| )(?:account ?(?:number|no|num)|bank ?account)$|계좌번호/, /^\d[\d-]{7,}$/],
  [/(?:^| )(?:address|addr|street)$|주소$/, /[가-힣]+(?:시|도|구|군|동|로|길)(?:\s|\d|$)/],
];

/* 값 자체의 모양만으로 알 수 있는 것. 괄호가 있으면 괄호 안이 값 */
const SHAPES = [
  /\b(?:pk\.)?eyJ[\w-]{10,}\.[\w-]{10,}(?:\.[\w-]*)?/g,
  /(?<![\w-])AIza[\w-]{35}(?![\w-])/g,               // 앱에 넣어 배포하는 Google API 키. 유출은 아니지만 확인할 값
  /\b(?:Bearer|Basic) {1,8}([A-Za-z0-9\-_.=+/]{16,})/g,
  /(?<!\d)\d{6}-[1-4]\d{6}(?!\d)/g,
  /(?<![\d-])(?:\d{4}[- ]){3}\d{4}(?![\d-])/g,
  /(?<![\w.-])(?=4|5[1-5]|2[2-7]|35|6(?:011|2|4[4-9]|5)|94)\d{16}(?![\w-]|\.\d)/g,
  /(?<!\w)(?<!\d\.)(?:(?:\+|00)?82[-. ]?(?:\(0\)|0)?[-. ]?|0)1[016789][-. ]?\d{3,4}[-. ]?\d{4}(?!\w|\.\d)/g,
  /(?<![\w.%+\-/:])(?!git@)[\w.+-]{1,64}(?:@|%40)(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}(?![\w-])/g,
];
/* 이름과 값의 짝. 이름은 "이름": 이나 글에 담긴 \"이름\": 이나 이름=, 이름: 모양이고 값은 그 바로 뒤. 이름을 먼저 보고 필요한 값만 읽음 */
const NAME = /(\\?")((?:[^"\\\n]|\\[^"\n]){1,80})\1\s{0,4}:\s{0,4}|(?<![\w가-힣])([A-Za-z가-힣][\w가-힣.\-[\]]{0,63})\s?[=:]\s?/g;
const VALUE = /\\"([^"\\\n]{1,4096})|"((?:[^"\\\n]|\\.){1,4096})|'([^'\n]{1,4096})|((?:(?:Bearer|Basic) )?(?:[^\s"'&,;)}\]\\]|\\(?!")){1,4096})/dy;

const words = (name) => String(name).replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[^A-Za-z0-9가-힣]+/g, ' ').replace(/\d+(?= |$)/g, '').trim().toLowerCase();
const random = (text) => text.length >= 8 && /\d/.test(text) && /[A-Za-z]/.test(text) || text.length >= 20 && /^[\w\-.=+/]+$/.test(text);

/* 가린 값, 해시, 자리표시자가 아니라 읽어서 바로 쓸 수 있는 글인지 */
export const readable = (text) => { const value = text.trim(); return value.length > 0 && !HIDDEN.test(value) && !BLANK.test(value) && !/^(?:0x)?[0-9a-f]{32,}$/i.test(value); };

const RULES = [
  [PASSWORD, (text) => text.length >= 4 && !HASHED.test(text)],
  [CODE, (text) => /^\d{3,10}$/.test(text)],
  [SECRET, random],
  [SESSION, (text) => text.length >= 12 && random(text)],
  ...PERSONAL.map(([rule, shape]) => [rule, (text) => shape.test(decode(text))]),
];
/* 알고리즘과 방식의 이름만 적은 글인지: PBKDF2-SHA256, AES256. 낱말로 시작하는 비밀번호(shadow123, aria2026)는 아님 */
const algorithm = (text) => /^[\w\-/ +.:()]+$/.test(text) && text.toLowerCase().match(/[a-z]+|\d+/g)?.every((part) => (/^\d/.test(part) ? SIZES : ALGORITHM).test(part));
/* 이름이 뜻하는 값의 조건. 비밀이나 개인정보의 이름이 아니면 undefined */
function meaning(name) {
  const said = words(name), key = said.replace(SEALED, ' ').replace(/\s+/g, ' ').trim();
  if (!key || NOT_VALUE.test(key)) return undefined;
  const [rule, test] = RULES.find(([one]) => one.test(key)) || [];
  if (key === said || !rule) return test;
  return rule === SESSION || rule === SECRET && !ISSUED.test(key) ? undefined : (text) => (rule !== SECRET || text.length >= 16 || !ENDS_SEALED.test(said)) && /[\d!@#%^&*?~]/.test(text) && !CLOSED.test(text) && !algorithm(text) && test(text);
}
const bare = (value) => (SCHEME.exec(value) || [''])[0].length;                 // Bearer 처럼 값 앞에 적는 인증 방식의 길이
function fits(test, value) {
  const text = value.slice(bare(value)).trim();
  return Boolean(text) && !HIDDEN.test(text) && !BLANK.test(text) && test(text);
}
const luhn = (digits) => [...digits].reverse().reduce((sum, d, i) => sum + (i % 2 ? (d * 2 > 9 ? d * 2 - 9 : d * 2) : Number(d)), 0) % 10 === 0;

const decode = (text) => { if (!text.includes('%')) return text; try { return decodeURIComponent(text); } catch { return text; } };

function merged(found) {
  const out = [];
  for (const [start, end] of found.sort((a, b) => a[0] - b[0] || a[1] - b[1])) {
    if (out.length && start < out[out.length - 1][1]) out[out.length - 1][1] = Math.max(out[out.length - 1][1], end); else out.push([start, end]);
  }
  return out;
}

/* 화면의 구간은 글자 단위. JS 문자열이 두 칸으로 세는 글자(이모지 등)가 있으면 다시 셈 */
function byCharacter(text, spans) {
  if (!spans.length || !/[\ud800-\udfff]/.test(text)) return spans;
  let at = 0, count = 0;
  const place = (offset) => { while (at < offset) { at += text.codePointAt(at) > 0xffff ? 2 : 1; count += 1; } return count; };
  return spans.map(([start, end]) => [place(start), place(end)]);
}

/* 저장소가 표시한 칸에서 노랗게 칠할 구간. 로그처럼 글 안에 든 값은 그 부분만이고, 구간을 정할 수 없는 값(점검자가 표시한 값 등)은 전체. 터미널 화면(tui/datagrid.py marks)과 같음 */
export function cellSpans(text, name, exposed) {
  const found = exposed ? exposedSpans(text, name) : [];
  return found.length || !exposed ? found : [[0, text.length]];
}

/* [[시작, 끝]]. name 은 값과 따로 적힌 이름 (헤더 이름, putString 의 첫 인자) */
export function exposedSpans(value, name = '') {
  const text = String(value ?? '').slice(0, LIMIT), whole = name && !/cookie/i.test(name) && meaning(name);
  const found = [];
  for (const shape of SHAPES) for (const m of text.matchAll(shape)) { const part = m[1] || m[0], end = m.index + m[0].length; if (!/^\d{16}$/.test(part) || luhn(part)) found.push([end - part.length, end]); }
  for (const m of text.matchAll(NAME)) {
    const test = meaning(m[2] || m[3]);
    if (!test) continue;
    VALUE.lastIndex = m.index + m[0].length;
    const hit = VALUE.exec(text), at = hit && hit.indices.findLast((span, i) => i && span);
    if (at && fits(test, text.slice(...at))) found.push([at[0] + bare(text.slice(...at)), at[1]]);
  }
  const paired = found.length && /^[\w.-]{1,64}=[^=]/.test(text);                 // 값이 다시 이름=값 모양이면 그 안의 값만
  return byCharacter(text, whole && !paired && fits(whole, text) ? [[bare(text), text.length]] : merged(found));
}
