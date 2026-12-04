/* Runs before first paint: sends www visitors to the bare domain, applies the saved theme
   (no flash of the wrong colours) and marks Apple devices so shortcut hints read ⌘ K. */
(function () {
  if (location.hostname === 'www.cybersecdigestdaily.com') { location.replace('https://cybersecdigestdaily.com' + location.pathname + location.search + location.hash); return; }
  var d = document.documentElement;
  try {
    var t = JSON.parse(localStorage.getItem('cd.theme') || '"system"');
    if (t === 'light' || t === 'dark') d.setAttribute('data-theme', t);
  } catch (e) { /* storage blocked: follow the system setting */ }
  var p = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent || '';
  if (/mac|iphone|ipad|ipod/i.test(p)) d.classList.add('mac');
})();
