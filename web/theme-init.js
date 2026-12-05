(function () {
  try {
    var theme = localStorage.getItem('berth_theme') === 'light' ? 'light' : 'dark';
    document.documentElement.dataset.theme = theme;
    var meta = document.getElementById('meta-theme-color');
    if (meta) meta.setAttribute('content', theme === 'light' ? '#f6f8fb' : '#080a0f');
  } catch (e) {}
})();
