/* Applies the saved theme before first paint, so there is no flash of the wrong colours. */
(function () {
  try {
    var t = JSON.parse(localStorage.getItem('cd.theme') || '"system"');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (e) { /* storage blocked: follow the system setting */ }
})();
