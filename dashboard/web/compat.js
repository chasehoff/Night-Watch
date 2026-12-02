// Loaded before the app as a plain script, so it runs even in a browser that cannot run the app.
// It fills in .at(), the one newer built-in the app uses, and if the app never starts it says why
// instead of leaving the loading spinner up forever. Keep this file plain ES5.
(function () {
  'use strict';
  function at(n) {
    n = Math.trunc(n) || 0;
    if (n < 0) n += this.length;
    return n < 0 || n >= this.length ? undefined : this[n];
  }
  [Array.prototype, String.prototype].forEach(function (p) {
    if (!p.at) Object.defineProperty(p, 'at', { value: at, writable: true, configurable: true });
  });

  var shown = false;
  function fail() {
    if (shown || window.NW_STARTED) return;
    var view = document.getElementById('view');
    if (!view) return;
    shown = true;
    var ua = navigator.userAgent;
    var safari = /Safari\//.test(ua) && !/Chrome\/|CriOS\/|Edg|Firefox\/|FxiOS\//.test(ua) ? / Version\/(\d+(\.\d+)?)/.exec(ua) : null;
    var apple = /iPad|iPhone|Macintosh/.test(ua);
    var box = document.createElement('div');
    box.className = 'bootfail';
    var title = document.createElement('b');
    title.textContent = 'Night Watch cannot run in this browser';
    var why = document.createElement('p');
    why.textContent = safari ? 'This is Safari ' + safari[1] + ', which is too old for the dashboard.' : 'This browser is too old for the dashboard.';
    var fix = document.createElement('p');
    fix.textContent = apple
      ? 'Update the device in Settings > General > Software Update (on a Mac: System Settings > Software Update), then open this page again.'
      : 'Update the browser, or open this page in a current Chrome, Edge, Firefox or Safari.';
    box.appendChild(title);
    box.appendChild(why);
    box.appendChild(fix);
    view.innerHTML = '';
    view.appendChild(box);
  }
  // A script that fails to load or parse before the app starts means it never will.
  window.addEventListener(
    'error',
    function (e) {
      if (window.NW_STARTED) return;
      if (e.target === window || (e.target && e.target.tagName === 'SCRIPT')) setTimeout(fail, 50);
    },
    true
  );
  // A browser too old for modules never runs the app at all, and reports nothing.
  setTimeout(fail, 20000);
})();
