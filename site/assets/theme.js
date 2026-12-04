/* Runs before first paint: sends www visitors to the bare domain, applies the saved theme
   (no flash of the wrong colours), marks Apple devices so shortcut hints read ⌘ K, and readies
   the Today shell that index.html ships (its date line, or hiding it when the link opens another view). */
(function () {
  if (location.hostname === 'www.cybersecdigestdaily.com') { location.replace('https://cybersecdigestdaily.com' + location.pathname + location.search + location.hash); return; }
  var d = document.documentElement;
  try {
    var t = JSON.parse(localStorage.getItem('cd.theme') || '"system"');
    if (t === 'light' || t === 'dark') d.setAttribute('data-theme', t);
  } catch (e) { /* storage blocked: follow the system setting */ }
  var p = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent || '';
  if (/mac|iphone|ipad|ipod/i.test(p)) d.classList.add('mac');
  // app.js removes .nt after its first render; until then the Today shell stays hidden on other views
  var r = location.hash.slice(1).split(/[/?]/)[0];
  if (r && r !== 'today') d.classList.add('nt');
  // Same local-date wording as the eyebrow app.js writes, so the line does not change width when data lands
  var n = new Date();
  d.style.setProperty('--cd-date', '"' + ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'][n.getDay()] + ' ' + n.getDate() + ' ' +
    ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'][n.getMonth()] + '"');
})();
