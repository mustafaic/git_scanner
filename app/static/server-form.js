(function () {
  var env = document.getElementById('environment');
  var ref = document.getElementById('credential_ref');
  var refs = document.getElementById('ssh-refs');
  var values = Array.from(refs.options);
  function update() {
    var prefix = env.value ? env.value + '-' : '';
    refs.replaceChildren(...values.filter(function (option) { return option.value.startsWith(prefix); }));
    ref.placeholder = prefix ? prefix + 'web' : 'prod-web / nonprod-web';
    ref.pattern = (prefix || '(prod|nonprod)-') + '[a-z0-9][a-z0-9_\\-]{0,55}';
  }
  env.addEventListener('change', update);
  update();
})();
