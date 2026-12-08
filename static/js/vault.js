(() => {
  const root = document.documentElement;
  root.classList.remove('no-js');

  const toggle = document.querySelector('[data-nav-toggle]');
  const rail = document.querySelector('[data-nav-rail]');
  const overlay = document.querySelector('[data-nav-overlay]');
  const closeNav = (restoreFocus = false) => {
    if (!rail || !toggle) return;
    const wasOpen = rail.classList.contains('is-open');
    rail.classList.remove('is-open');
    overlay && overlay.classList.remove('is-open');
    toggle.setAttribute('aria-expanded', 'false');
    toggle.setAttribute('aria-label', 'Open navigation menu');
    document.body.classList.remove('nav-open');
    if (restoreFocus && wasOpen) toggle.focus({ preventScroll: true });
  };
  const openNav = () => {
    if (!rail || !toggle) return;
    rail.classList.add('is-open');
    overlay && overlay.classList.add('is-open');
    toggle.setAttribute('aria-expanded', 'true');
    toggle.setAttribute('aria-label', 'Close navigation menu');
    document.body.classList.add('nav-open');
    const first = rail.querySelector('a[href], button:not([disabled])');
    first && first.focus({ preventScroll: true });
  };
  if (toggle && rail) {
    toggle.addEventListener('click', () => {
      rail.classList.contains('is-open') ? closeNav(true) : openNav();
    });
    overlay && overlay.addEventListener('click', () => closeNav(true));
    rail.querySelectorAll('a').forEach((a) => a.addEventListener('click', () => {
      if (window.matchMedia('(max-width: 960px)').matches) closeNav();
    }));
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeNav(true); });
    window.addEventListener('resize', () => { if (!window.matchMedia('(max-width: 960px)').matches) closeNav(); });
  }

  document.querySelectorAll('input[type="password"]').forEach((input) => {
    if (input.dataset.pwToggle === 'off' || input.closest('[data-pw-wrap]')) return;
    const wrap = document.createElement('div');
    wrap.className = 'pw-wrap';
    wrap.setAttribute('data-pw-wrap', '1');
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'pw-toggle';
    btn.setAttribute('aria-label', 'Show password');
    btn.setAttribute('aria-pressed', 'false');
    btn.textContent = 'Show';
    btn.addEventListener('click', () => {
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.textContent = show ? 'Hide' : 'Show';
      btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      btn.setAttribute('aria-pressed', String(show));
      input.focus({ preventScroll: true });
      try { const end = input.value.length; input.setSelectionRange(end, end); } catch (_) {}
    });
    wrap.appendChild(btn);
  });

  const dialog = document.getElementById('confirm-dialog');
  const dialogMsg = document.getElementById('confirm-dialog-message');
  const dialogAccept = document.getElementById('confirm-dialog-accept');
  let pendingForm = null;
  let lastTrigger = null;

  document.querySelectorAll('form[data-confirm]').forEach((form) => {
    form.addEventListener('submit', (e) => {
      if (form.dataset.confirmed === 'true') return;
      const msg = form.getAttribute('data-confirm') || 'Are you sure?';
      if (dialog && typeof dialog.showModal === 'function' && dialogMsg) {
        e.preventDefault();
        pendingForm = form;
        lastTrigger = document.activeElement;
        dialogMsg.textContent = msg;
        dialog.showModal();
        dialogAccept && dialogAccept.focus();
      } else if (!window.confirm(msg)) {
        e.preventDefault();
      }
    });
  });
  if (dialog) {
    dialog.addEventListener('close', () => {
      if (dialog.returnValue === 'ok' && pendingForm) {
        pendingForm.dataset.confirmed = 'true';
        if (pendingForm.requestSubmit) pendingForm.requestSubmit();
        else pendingForm.submit();
      } else if (lastTrigger && typeof lastTrigger.focus === 'function') {
        lastTrigger.focus();
      }
      pendingForm = null;
      lastTrigger = null;
    });
  }

  const otp = document.getElementById('id_code');
  if (otp) {
    otp.focus({ preventScroll: true });
    otp.setAttribute('inputmode', 'numeric');
    otp.setAttribute('autocomplete', 'one-time-code');
  }

  document.querySelectorAll('form[data-resend-seconds]').forEach((form) => {
    const seconds = parseInt(form.getAttribute('data-resend-seconds') || '60', 10);
    const btn = form.querySelector('[data-resend-button]');
    const label = form.querySelector('[data-resend-label]');
    if (!btn || !seconds || seconds <= 0) return;
    const key = 'tv_resend_' + window.location.pathname;
    const now = () => Math.floor(Date.now() / 1000);
    let until = parseInt(sessionStorage.getItem(key) || '0', 10);
    if (!until || until < now()) { until = now() + seconds; sessionStorage.setItem(key, String(until)); }
    const render = () => {
      const left = until - now();
      if (left <= 0) {
        btn.disabled = false;
        btn.removeAttribute('aria-disabled');
        if (label) label.textContent = 'You can request a new code now.';
        sessionStorage.removeItem(key);
        return;
      }
      btn.disabled = true;
      btn.setAttribute('aria-disabled', 'true');
      if (label) label.textContent = 'You can request a new code in ' + left + 's.';
      window.setTimeout(render, 1000);
    };
    form.addEventListener('submit', () => { sessionStorage.setItem(key, String(now() + seconds)); });
    render();
  });

  const file = document.getElementById('id_file');
  const title = document.getElementById('id_title');
  const meta = document.getElementById('upload-file-meta');
  if (file) {
    file.addEventListener('change', () => {
      const f = file.files && file.files[0];
      if (!f) { if (meta) meta.textContent = ''; return; }
      const name = f.name || '';
      if (title && !title.value.trim()) {
        title.value = name.replace(/\.[^.]+$/, '').replace(/[_-]+/g, ' ').trim().slice(0, 255);
      }
      if (meta) {
        const size = f.size;
        const label = size < 1024 ? size + ' B' : (size < 1048576 ? (size/1024).toFixed(1) + ' KB' : (size/1048576).toFixed(1) + ' MB');
        meta.textContent = 'Selected: ' + name + ' (' + label + ')';
      }
    });
  }
})();
