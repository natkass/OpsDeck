(function () {
  try {
    var saved = localStorage.getItem('opsdeck.theme');
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.dataset.theme = saved;
    }
  } catch (e) {}
})();
