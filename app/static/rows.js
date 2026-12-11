/* Tiklanabilir tablo satirlari.
   Liste sayfalarinda satirin TAMAMI detay sayfasina gider (kullanici karari
   2026-11-11) -- oncesinde sadece hucre icindeki alti-cizili renkli link
   tiklanabilirdi.

   PROGRESSIVE ENHANCEMENT: her satirin birincil hucresinde GERCEK bir <a>
   durmaya devam eder (bkz. .row-link-target). Bu script sadece "satirin
   bos alanina tiklamak da ayni yere gitsin" davranisini ekler -- JS
   kapaliysa link normal sekilde calismaya devam eder, klavyeyle gezinme ve
   "yeni sekmede ac" (orta tus / Ctrl+tik) her durumda korunur. */
/* Belge duzeyinde dinlenir (2026-12-11): canli yenilemeyle (nav.js) yerine konan satirlar da calisir. */
(function () {
  // Satir icindeki kendi islevi olan ogelere yapilan tiklamalar satir
  // navigasyonunu TETIKLEMEZ (ör. "Hariç tut" butonu, popover ozeti, form
  // alani, hucredeki baska bir link).
  function isInteractive(target) {
    return !!target.closest('a, button, input, select, textarea, label, summary, details, form, dialog');
  }

  function rowOf(event) {
    var row = event.target.closest ? event.target.closest('tr.row-link[data-href]') : null;
    return row && !isInteractive(event.target) ? row : null;
  }

  document.addEventListener('click', function (event) {
    var row = rowOf(event);
    if (!row || event.button !== 0) return;
    // Kullanici metin seciyorsa (ör. bir SHA'yi kopyalamak icin) sayfayi
    // degistirmek can sikici olurdu.
    var selection = window.getSelection();
    if (selection && String(selection).length > 0) return;
    var href = row.getAttribute('data-href');
    if (event.metaKey || event.ctrlKey || event.shiftKey) {
      window.open(href, '_blank', 'noopener');
      return;
    }
    window.location.assign(href);
  });

  // Orta tus = yeni sekmede ac (gercek bir link gibi davran).
  document.addEventListener('auxclick', function (event) {
    var row = rowOf(event);
    if (!row || event.button !== 1) return;
    event.preventDefault();
    window.open(row.getAttribute('data-href'), '_blank', 'noopener');
  });
})();
