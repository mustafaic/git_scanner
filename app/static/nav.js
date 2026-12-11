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

/* Arka planda suren bir islem varken (ör. "Simdi kontrol et" kuyrukta) sayfa kendini yeniler; islem
   bitince sunucu isareti (data-auto-refresh) koymaz ve yenileme durur. Ilk dakika birkac saniyede bir,
   sonra 15 saniyede bir (ilk tarama dakikalar surebilir: 1 dakikada durunca "Taraniyor" takili kaliyordu);
   toplam ~15 dakikadan sonra durur. Acik bir menu / onay penceresi / yazilan bir alan varken yenilenmez
   (yenileme acik menuyu kapatiyordu: "menu calismiyor" gibi gorunuyordu). */
document.addEventListener('DOMContentLoaded', function () {
  var el = document.querySelector('[data-auto-refresh]');
  if (!el) { sessionStorage.removeItem('autoRefreshCount'); return; }
  var count = parseInt(sessionStorage.getItem('autoRefreshCount') || '0', 10);
  if (count >= 75) return;
  var seconds = count < 20 ? (parseInt(el.getAttribute('data-auto-refresh'), 10) || 3) : 15;
  // Kaydedilmemis bir degisiklik (ör. repo seciminde isaretlenen kutular) yenilemeyle kaybolmasin.
  var dirty = false;
  function markDirty(event) { if (event.target.closest && event.target.closest('form')) dirty = true; }
  document.addEventListener('change', markDirty);
  document.addEventListener('input', markDirty);

  function busy() {
    if (dirty) return true;
    if (document.querySelector('details.popover[open], dialog[open]')) return true;
    var active = document.activeElement;
    return !!(active && /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName));
  }
  function reload() {
    if (busy()) { setTimeout(reload, 1000); return; }
    sessionStorage.setItem('autoRefreshCount', String(count + 1));
    window.location.reload();
  }
  setTimeout(reload, seconds * 1000);
});
