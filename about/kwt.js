// First the log goes by for five seconds: a line is an entry number and a name, the names are invented, the numbers run at the true speed of one reading, and it stops at a name with a watched word in it.
// Then a visitor's own name: four tricks on it, scored in this page by the engine of the console. Nothing is looked up and nothing is sent.
(function () {
  'use strict';
  var here = document.currentScript.src, ar = document.documentElement.lang === 'ar', $ = function (id) { return document.getElementById(id); }, at = function (f) { return new URL(f, here).href; };
  var calm = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches, any = function (a) { return a[Math.floor(Math.random() * a.length)]; }, num = function (n) { return Math.round(n).toLocaleString('en-US'); };

  /* the log */
  var log = $('log'), count = $('count'), again = $('again'), RATE = +log.getAttribute('data-rate'), SECONDS = 5, busy = false, hit = log.lastElementChild, LINES = log.children.length;
  var A = ['noor', 'bahar', 'tamr', 'dar', 'cloud', 'shop', 'blog', 'photo', 'cafe', 'garden', 'school', 'travel', 'books', 'music', 'print', 'farm', 'clinic', 'studio', 'market', 'repair', 'taxi', 'design', 'rain', 'pearl', 'dune', 'palm', 'sail', 'lamp'], B = ['app', 'web', 'store', 'mail', 'news', 'club', 'lab', 'house', 'online', 'art', 'kids', 'home'];
  function name() { var a = any(A), b = any(B); return any([a + '-' + b, 'www.' + a + b, a + Math.floor(Math.random() * 90 + 10), 'mail.' + a, b + '.' + a, a + b]) + '.example'; }
  function line(n) { var li = document.createElement('li'), i = document.createElement('i'), b = document.createElement('b'); i.textContent = num(n); b.textContent = name(); li.appendChild(i); li.appendChild(b); return li; }
  function run() {
    if (busy) return; busy = true; again.disabled = true; hit.remove(); while (log.children.length < LINES) log.insertBefore(line(0), log.firstChild);
    var from = performance.now(), last = -999; log.classList.add('go');
    requestAnimationFrame(function step(now) {
      var s = Math.max(0, (now - from) / 1000), done = s >= SECONDS; count.textContent = num(RATE * Math.min(s, SECONDS));
      if (done || now - last > 105) { last = now; log.firstElementChild.remove(); log.appendChild(done ? hit : line(RATE * s)); }
      if (done) { log.classList.remove('go'); busy = false; again.disabled = false; } else requestAnimationFrame(step);
    });
  }
  if (!calm && 'IntersectionObserver' in window) { var see = new IntersectionObserver(function (e) { if (e[0].isIntersecting) { see.disconnect(); run(); } }, { threshold: .7 }); see.observe(log); }
  again.addEventListener('click', run); again.hidden = calm;

  /* a name of your own */
  var DIGIT = { o: '0', l: '1', i: '1', e: '3', a: '4', s: '5', t: '7', b: '8', g: '9' }, OTHER = { a: 'а', c: 'с', e: 'е', i: 'і', j: 'ј', o: 'о', p: 'р', s: 'ѕ', x: 'х', y: 'у' };
  var code = function (c) { return 'U+' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0'); }, bdi = function (s) { return '<bdi dir="ltr">' + s + '</bdi>'; };
  function swap(s, map) { for (var i = 0; i < s.length; i++) if (map[s[i]]) return { name: s.slice(0, i) + map[s[i]] + s.slice(i + 1), odd: [i], was: s[i], is: map[s[i]] }; return null; }
  var TRICK = {
    lure: function (s) { return { name: s + '-login', odd: [0, 1, 2, 3, 4, 5].map(function (i) { return s.length + i; }), say: ar ? 'اسمك كما هو، وبعده كلمة تدعو إلى تسجيل الدخول.' : 'Your name as it is, with a word after it that asks people to sign in.' }; },
    digit: function (s) { var x = swap(s, DIGIT); if (x) x.say = ar ? 'الرقم ' + bdi(x.is) + ' مكان الحرف ' + bdi(x.was) + '.' : 'The digit ' + x.is + ' in place of the letter ' + x.was + '.'; return x || { none: ar ? 'ليس في اسمك حرف يشبهه رقم، فلا تصلح معه هذه الحيلة.' : 'No letter of your name looks like a digit, so this trick does not work on it.' }; },
    other: function (s) { var x = swap(s, OTHER); if (x) x.say = ar ? 'الحرف المعلم سيريلي ورمزه ' + bdi(code(x.is)) + '، وحرفك رمزه ' + bdi(code(x.was)) + '، ولا تفرق بينهما العين.' : 'The marked letter is Cyrillic, ' + code(x.is) + '. Yours is ' + code(x.was) + '. The eye cannot tell them apart.'; return x || { none: ar ? 'ليس في اسمك حرف له شبيه في الأبجدية السيريلية.' : 'No letter of your name has a twin in the Cyrillic alphabet.' }; },
    slip: function (s) { return { name: s.slice(0, -1) + s[s.length - 2], odd: [s.length - 1], say: ar ? 'الحرف الأخير كتب خطأ.' : 'The last letter is mistyped.' }; }
  };
  var ZERO = $('mine').getAttribute('data-zero'), BACK = ar ? 'يصير اسمك إذا ردت حروفه وأرقامه إلى ما تشبهه' : 'It becomes your name once its look-alikes are turned back';
  var label = '3li', domain = '3li.info', kind = 'lure', engine = null, loading = null, keys = [].slice.call(document.querySelectorAll('[data-trick]'));
  function script(src) { return new Promise(function (ok, no) { var s = document.createElement('script'); s.src = src; s.onload = ok; s.onerror = no; document.head.appendChild(s); }); }
  function ready() { return loading || (loading = script(at('../demo/engine-data.js')).then(function () { return script(at('../demo/engine.js')); })); }
  function build() {
    var K = window.KCW, sk = K.brandSkeleton(label), own = { name: label, short_name: label, domains: [domain], keywords: [label], arabic_keywords: [], aliases: [], industry: 'custom', priority: 'critical', primary_labels: [label], alias_labels: sk !== label && sk.length > 2 ? [sk] : [], phrases: [], arabic_normalized: [] };
    engine = K.createEngine({ brands: K.data.brands.concat([own]), protectedBrands: K.data.protected_brands.concat([domain]) });
  }
  function letters(row, text, n, odd) { row.textContent = ''; for (var i = 0; i < n; i++) { var s = document.createElement('span'); s.textContent = text[i] || ''; if (odd && odd.indexOf(i) >= 0) s.className = 'odd'; row.appendChild(s); } }
  function show() {
    keys.forEach(function (k) { k.setAttribute('aria-pressed', String(k.getAttribute('data-trick') === kind)); });
    return ready().then(function () {
      if (!engine) build(); var x = TRICK[kind](label), n = Math.max(9, label.length + 6), why = $('why'), p = null, score = 0; $('cmp').style.setProperty('--n', n); letters($('yours'), label, n); letters($('fake'), x.name || '', n, x.odd);
      $('say').innerHTML = x.none || x.say; if (!x.none) { p = engine.scan(x.name + '.example', {}, 'site', false).phishing; score = Math.round(p.risk_score); }
      $('score').textContent = x.none ? '' : score; $('fill').style.width = score + '%'; $('fill').className = p ? 'lv-' + p.risk_level : '';
      why.innerHTML = !p ? '' : p.risk_score ? p.indicators.slice().sort(function (a, b) { return b.weight - a.weight; }).map(function (i) { return '<li><span>' + (i.type === 'leet_brand' || i.type === 'idn_homograph' ? BACK : window.KCW_WORDS.say(i)[ar ? 1 : 0]) + '</span><b dir="ltr">+' + i.weight + '</b></li>'; }).join('') : '<li><span>' + ZERO + '</span><b>0</b></li>';
    }).catch(function () { $('say').textContent = ar ? 'تعذر تحميل المحرك، فجرب الاسم داخل الأداة.' : 'The engine did not load. Try the name in the console.'; });
  }
  keys.forEach(function (k) { k.disabled = false; k.addEventListener('click', function () { kind = k.getAttribute('data-trick'); show(); }); });
  var form = $('own'); form.hidden = false; form.addEventListener('submit', function (e) {
    e.preventDefault(); var v = form.querySelector('input').value.trim().toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/[\/?#:].*$/, '').replace(/^www\./, '');
    ready().then(function () {
      var K = window.KCW, d = K.normalizeDomain(v.indexOf('.') < 0 ? v + '.example' : v), l = d ? K.parseDomain(d).label : ''; if (!/^[a-z0-9-]{3,16}$/.test(l)) { $('say').textContent = ar ? 'اكتب اسما بالحروف اللاتينية من 3 أحرف إلى 16.' : 'Type a name of 3 to 16 Latin letters.'; return; }
      label = l; domain = d; engine = null; show();
    }).catch(show);
  });
})();
