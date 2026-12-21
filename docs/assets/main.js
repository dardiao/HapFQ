(function(){
  var saved = null;
  try { saved = localStorage.getItem('hapfq-theme'); } catch(e){}
  if (saved) document.documentElement.setAttribute('data-theme', saved);
  else if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches)
    document.documentElement.setAttribute('data-theme','light');
  var btn = document.getElementById('themeBtn');
  if (btn) btn.addEventListener('click', function(){
    var cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', cur);
    try { localStorage.setItem('hapfq-theme', cur); } catch(e){}
  });
  // Highlight the download card matching the visitor's platform.
  var ua = navigator.userAgent || '';
  var plat = /Mac/.test(ua) ? 'mac' : (/Win/.test(ua) ? 'win' : '');
  if (plat) {
    var card = document.querySelector('[data-plat="'+plat+'"]');
    if (card) {
      card.style.borderColor = 'var(--accent)';
      var tag = card.querySelector('.your-os');
      if (tag) tag.style.display = 'inline-block';
    }
  }
})();
