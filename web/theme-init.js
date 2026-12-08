(function () {
  try {
    var theme = localStorage.getItem('berth_theme') === 'light' ? 'light' : 'dark';
    document.documentElement.dataset.theme = theme;
    var meta = document.getElementById('meta-theme-color');
    if (meta) meta.setAttribute('content', theme === 'light' ? '#f4f6fa' : '#0b0e14');
    var savedLang = localStorage.getItem('berth_lang');
    var lang = savedLang || ((navigator.language || '').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en');
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
  } catch (e) {}
})();
