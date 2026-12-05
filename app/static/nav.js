document.addEventListener('DOMContentLoaded', function () {
  document.querySelectorAll('select.auto-submit').forEach(function (select) {
    select.addEventListener('change', function () { select.form.submit(); });
  });

  var toggle = document.getElementById('sidebar-toggle');
  var sidebar = document.getElementById('sidebar');
  var backdrop = document.getElementById('sidebar-backdrop');
  if (!toggle || !sidebar || !backdrop) return;

  function close() {
    sidebar.classList.remove('open');
    backdrop.classList.remove('open');
    toggle.setAttribute('aria-expanded', 'false');
  }

  function open() {
    sidebar.classList.add('open');
    backdrop.classList.add('open');
    toggle.setAttribute('aria-expanded', 'true');
  }

  toggle.addEventListener('click', function () {
    if (sidebar.classList.contains('open')) close(); else open();
  });
  backdrop.addEventListener('click', close);
  sidebar.querySelectorAll('nav a').forEach(function (a) {
    a.addEventListener('click', close);
  });
});

/* Arka planda suren bir islem varken (ör. "Simdi kontrol et" kuyrukta) sayfa kendini birkac
   saniyede bir yeniler; islem bitince sunucu isareti (data-auto-refresh) koymaz ve yenileme durur.
   En fazla 20 kez (yaklasik 1 dakika) -- takilan bir isi sonsuza kadar yenilemesin. */
document.addEventListener('DOMContentLoaded', function () {
  var el = document.querySelector('[data-auto-refresh]');
  if (!el) { sessionStorage.removeItem('autoRefreshCount'); return; }
  var count = parseInt(sessionStorage.getItem('autoRefreshCount') || '0', 10);
  if (count >= 20) return;
  var seconds = parseInt(el.getAttribute('data-auto-refresh'), 10) || 3;
  setTimeout(function () {
    sessionStorage.setItem('autoRefreshCount', String(count + 1));
    window.location.reload();
  }, seconds * 1000);
});
