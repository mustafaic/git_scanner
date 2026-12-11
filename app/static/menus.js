/* Satir menusu ("..." tusu) konumlandirmasi.

   SORUN: `.table-wrap` yatay kaydirma icin `overflow-x: auto` tasir. CSS
   spesifikasyonuna gore bir eksende auto/scroll varsa diger eksen de
   "visible" KALAMAZ -- yani panel dikeyde de kirpilir. Bu yuzden tablo
   icindeki `position: absolute` bir menu paneli tablonun kenarinda kesilip
   gorunmez oluyordu (bildirilen hata).

   COZUM: panel `position: fixed` (CSS'te tanimli) ve koordinatlari burada,
   tetikleyicinin ekrandaki gercek konumundan hesaplanir. `fixed` eleman
   kapsayicinin overflow'undan etkilenmez; ekran kenarina tasarsa sola/
   yukari cevrilir.
   2026-12-11 (sirket bilgisayari, Chrome): menu acilip ANINDA kapaniyordu. Iki neden:
   (1) Kaydirmada menuyu kapatan dinleyici: dar ekranda tablo yatay tasarken "..." tusuna
       tiklamak tusu gorunur alana kaydirir (odak) -> scroll olayi -> menu ayni anda kapanir.
       Artik kaydirmada menu KAPANMAZ, tetikleyiciye yeniden hizalanir; tetikleyici ekrandan
       tamamen cikarsa kapanir.
   (2) Dinleyiciler sayfa yuklenirken her menuye tek tek baglaniyordu; sonradan yerine konan
       satirlar (canli yenileme, nav.js) menusuz kaliyordu. Artik belge duzeyinde (delegasyon)
       dinlenir: sonradan eklenen menuler de calisir. */
(function () {
  var MARGIN = 8;

  function openMenus() {
    return Array.prototype.slice.call(document.querySelectorAll('details.row-menu[open]'));
  }

  function place(menu) {
    var summary = menu.querySelector('summary');
    var panel = menu.querySelector('.popover-panel');
    if (!summary || !panel) return;
    var trigger = summary.getBoundingClientRect();
    // Tetikleyici ekrandan tamamen ciktiysa panel havada kalmasin.
    if (trigger.bottom < 0 || trigger.top > window.innerHeight || trigger.right < 0 || trigger.left > window.innerWidth) {
      menu.open = false;
      return;
    }
    panel.style.top = '0px';
    panel.style.left = '0px';
    var box = panel.getBoundingClientRect();

    // Varsayilan: tetikleyicinin ALTINA, SAG kenarlari hizali.
    var left = trigger.right - box.width;
    var top = trigger.bottom + 4;
    if (left < MARGIN) left = MARGIN;
    if (left + box.width > window.innerWidth - MARGIN) {
      left = Math.max(MARGIN, window.innerWidth - MARGIN - box.width);
    }
    // Alta sigmiyorsa tetikleyicinin USTUNE ac.
    if (top + box.height > window.innerHeight - MARGIN) {
      var above = trigger.top - 4 - box.height;
      top = above >= MARGIN ? above : Math.max(MARGIN, window.innerHeight - MARGIN - box.height);
    }
    panel.style.left = left + 'px';
    panel.style.top = top + 'px';
  }

  function closeAll(except) {
    openMenus().forEach(function (m) { if (m !== except) m.open = false; });
  }

  // `toggle` kabarcik yapmaz; yakalama (capture) asamasinda belge duzeyinde dinlenir.
  document.addEventListener('toggle', function (event) {
    var menu = event.target;
    if (!menu || !menu.matches || !menu.matches('details.row-menu')) return;
    if (menu.open) {
      closeAll(menu);
      place(menu);
      // Yerlesim (font, animasyon) bir kare sonra degisebilir: bir kez daha hizala.
      window.requestAnimationFrame(function () { if (menu.open) place(menu); });
    }
  }, true);

  // Dis tiklama / Esc -> kapat. Kaydirma / boyut degisimi -> yeniden hizala.
  document.addEventListener('click', function (event) {
    if (!event.target.closest || !event.target.closest('details.row-menu')) closeAll(null);
  });
  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape') closeAll(null);
  });
  var pending = false;
  function realign() {
    if (pending) return;
    pending = true;
    window.requestAnimationFrame(function () {
      pending = false;
      openMenus().forEach(place);
    });
  }
  window.addEventListener('resize', realign);
  window.addEventListener('scroll', realign, true);
})();

/* Diger acilir paneller (ör. "Disa aktar" menusu): dis tiklama veya Esc ile kapanir. */
document.addEventListener('DOMContentLoaded', function () {
  var pops = Array.prototype.slice.call(document.querySelectorAll('details.popover:not(.row-menu)'));
  if (!pops.length) return;
  document.addEventListener('click', function (event) {
    pops.forEach(function (p) { if (p.open && !p.contains(event.target)) p.open = false; });
  });
  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape') pops.forEach(function (p) { p.open = false; });
  });
});
