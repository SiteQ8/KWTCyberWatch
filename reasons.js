// What the engine found in a name, said in English and in Arabic. The front page and the page about the tool both read it.
(function () {
  'use strict';
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); };
  var ltr = function (s) { return '<bdi dir="ltr">' + esc(s) + '</bdi>'; };
  var LEVEL = { critical: ['critical risk', 'خطر حرج'], high: ['high risk', 'خطر مرتفع'], medium: ['medium risk', 'خطر متوسط'], low: ['low risk', 'خطر منخفض'], clean: ['no strong sign', 'لا علامة قوية'] };
  var tail = function (i) { return (String(i.detail).split(/: | with /).pop() || '').replace(/^'|'$/g, ''); };
  var SAY = {
    phishing_keyword: function (i) { return ['Lure word: ' + esc(i.keyword), 'كلمة استدراج: ' + ltr(i.keyword)]; },
    brand_combo: function (i) { return ['The brand name ' + esc(i.token) + ' joined to ' + esc(tail(i)), 'اسم العلامة ' + ltr(i.token) + ' مركب مع ' + ltr(tail(i))]; },
    brand_typosquat: function (i) { return ['A misspelling of ' + esc(i.token), 'خطأ إملائي في اسم العلامة ' + ltr(i.token)]; },
    brand_hyphenation: function (i) { return ['The brand name ' + esc(i.token) + ' split by hyphens', 'اسم العلامة ' + ltr(i.token) + ' مقطع بشرطات']; },
    brand_keyword: function (i) { return ['The brand name ' + esc(i.token) + ' inside a longer word', 'اسم العلامة ' + ltr(i.token) + ' داخل كلمة أطول']; },
    brand_tld_swap: function (i) { return ['The brand name ' + esc(i.token) + ' under another ending', 'اسم العلامة ' + ltr(i.token) + ' بنهاية أخرى']; },
    brand_in_subdomain: function (i) { return ['The brand name ' + esc(i.token) + ' in front of another domain', 'اسم العلامة ' + ltr(i.token) + ' أمام نطاق آخر']; },
    leet_brand: function (i) { return ['Digits in place of letters in ' + esc(i.token), 'أرقام بدل الحروف في ' + ltr(i.token)]; },
    idn_homograph: function (i) { return ['Letters that look like ' + esc(i.token), 'حروف تشبه ' + ltr(i.token)]; },
    brand_priority: function () { return ['A brand of critical priority', 'علامة ذات أولوية حرجة']; },
    brand_lure_synergy: function () { return ['Brand and lure word together', 'اجتماع العلامة وكلمة الاستدراج']; },
    brand_on_risky_tld: function () { return ['A brand name on such an ending', 'اسم علامة على هذه النهاية']; },
    medium_risk_tld: function (i) { return ['An ending that is often abused: ' + esc(tail(i)), 'نهاية يكثر استغلالها: ' + ltr(tail(i))]; },
    high_risk_tld: function (i) { return ['An ending known for abuse: ' + esc(tail(i)), 'نهاية معروفة بالاستغلال: ' + ltr(tail(i))]; },
    punycode_idn: function () { return ['Written with letters outside plain Latin', 'اسم فيه حروف غير لاتينية']; },
    mixed_script: function () { return ['Letters of two alphabets in one name', 'حروف من أبجديتين في اسم واحد']; },
    fake_official: function (i) { return ['Government wording outside gov.kw', 'عبارة حكومية خارج ' + ltr('gov.kw')]; },
    embedded_tld_token: function (i) { return ['A country or domain ending inside the name: ' + esc(tail(i)), 'رمز دولة أو نهاية نطاق داخل الاسم: ' + ltr(tail(i))]; },
    excessive_hyphens: function () { return ['Many hyphens in the name', 'شرطات كثيرة في الاسم']; },
    excessive_subdomains: function () { return ['Many parts before the domain', 'أجزاء كثيرة قبل النطاق']; },
    long_domain: function () { return ['An unusually long name', 'اسم أطول من المعتاد']; },
    numeric_padding: function () { return ['Many digits in the name', 'أرقام كثيرة في الاسم']; },
    high_entropy: function () { return ['Letters that look random', 'حروف تبدو عشوائية']; },
    free_hosting_platform: function () { return ['On a free hosting platform', 'على منصة استضافة مجانية']; },
    arabic_lure_keyword: function () { return ['An Arabic lure word', 'كلمة استدراج عربية']; },
    arabic_brand_keyword: function () { return ['The brand name in Arabic', 'اسم العلامة بالعربية']; },
    ip_address_host: function () { return ['An IP address instead of a name', 'عنوان IP بدل الاسم']; },
    invalid_hostname: function () { return ['Characters a domain cannot have', 'رموز لا تصح في اسم نطاق']; },
    protected_brand_domain: function () { return ['The official domain of the brand', 'النطاق الرسمي للعلامة']; }
  };
  window.KCW_WORDS = { level: LEVEL, say: function (i) { return SAY[i.type] ? SAY[i.type](i) : [esc(i.detail), ltr(i.detail)]; } };
})();
