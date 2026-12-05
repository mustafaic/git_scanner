(function () {
  var saved = localStorage.getItem('theme');
  if (saved === 'light' || saved === 'dark') {
    document.documentElement.setAttribute('data-theme', saved);
  }
})();

// Tema anahtari: hangi SVG ikonun (ay/gunes) gorunecegini CSS belirler
// (bkz. components.css .theme-icon-*); burada yalniz etiket ve aria-label guncellenir.
document.addEventListener('DOMContentLoaded', function () {
  var buttons = document.querySelectorAll('.js-theme-toggle');
  if (!buttons.length) return;

  function current() {
    var attr = document.documentElement.getAttribute('data-theme');
    if (attr === 'light' || attr === 'dark') return attr;
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function render() {
    var text = current() === 'dark' ? 'Açık temaya geç' : 'Koyu temaya geç';
    buttons.forEach(function (btn) {
      var label = btn.querySelector('.label');
      if (label) label.textContent = text;
      btn.setAttribute('aria-label', text);
      btn.setAttribute('title', text);
    });
  }

  buttons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var next = current() === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      localStorage.setItem('theme', next);
      render();
    });
  });

  render();
});
