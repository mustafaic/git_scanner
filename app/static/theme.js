(function () {
  var saved = localStorage.getItem('theme');
  if (saved === 'light' || saved === 'dark') {
    document.documentElement.setAttribute('data-theme', saved);
  }
})();

// Tema secimi: [gunes | ay] segment dugmeleri (.js-theme-set[data-theme-set]). Secim
// localStorage'da saklanir; hic secilmemisse isletim sistemi tercihi gecerlidir ve o anki
// etkin tema "basili" gosterilir. Eski tek dugmeli .js-theme-toggle da desteklenir.
document.addEventListener('DOMContentLoaded', function () {
  var setters = document.querySelectorAll('.js-theme-set');
  var toggles = document.querySelectorAll('.js-theme-toggle');
  if (!setters.length && !toggles.length) return;

  function current() {
    var attr = document.documentElement.getAttribute('data-theme');
    if (attr === 'light' || attr === 'dark') return attr;
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function apply(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('theme', theme);
    render();
  }

  function render() {
    var now = current();
    setters.forEach(function (btn) {
      var on = btn.getAttribute('data-theme-set') === now;
      btn.classList.toggle('is-on', on);
      btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
  }

  setters.forEach(function (btn) {
    btn.addEventListener('click', function () { apply(btn.getAttribute('data-theme-set')); });
  });
  toggles.forEach(function (btn) {
    btn.addEventListener('click', function () { apply(current() === 'dark' ? 'light' : 'dark'); });
  });

  render();
});
