(function () {
  try {
    var saved = localStorage.getItem('opsdeck.theme');
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.dataset.theme = saved;
    }
    var light = document.documentElement.dataset.theme === 'light';
    var meta = document.getElementById('themeColor');
    if (meta) meta.setAttribute('content', light ? '#f4f6f9' : '#0a101c');
  } catch (e) {}
})();
