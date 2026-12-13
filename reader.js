(function () {
  'use strict';

  const STORAGE_KEY = 'o32_reader_state_v1';
  const PREFS_KEY = 'o32_reader_prefs_v1';
  const SITE_ORIGIN = 'https://blog.offensive32.com';

  const THEMES = [
    {
      id: 'neon', label: 'NEON', title: 'NEON_CYAN', swatch: '#00fff9', metaColor: '#0a0a0a',
      vars: {
        bgPrimary: '#0a0a0a', bgSecondary: '#0d1117', bgTerminal: '#0c0c0c',
        cyan: '#00fff9', magenta: '#ff00ff', green: '#00ff41', yellow: '#f0ff00',
        textPrimary: '#e0e0e0', textDim: '#666666', border: '#1a1a1a', scanline: 1,
      },
    },
    {
      id: 'invert', label: 'INVERT', title: 'NEON_INVERT', swatch: '#e6002e', metaColor: '#f5f6f8',
      vars: {
        bgPrimary: '#f5f6f8', bgSecondary: '#e9ecf1', bgTerminal: '#ffffff',
        cyan: '#e6002e', magenta: '#009429', green: '#c40095', yellow: '#1a00e6',
        textPrimary: '#141414', textDim: '#5e6470', border: '#cfd5df', scanline: 0.22,
      },
    },
    {
      id: 'doom', label: 'DOOM', title: 'DOOM_ETERNAL', swatch: '#ff5500', metaColor: '#0b0605',
      vars: {
        bgPrimary: '#0b0605', bgSecondary: '#170c09', bgTerminal: '#120806',
        cyan: '#ff5500', magenta: '#ef2b2b', green: '#5cff1a', yellow: '#ffcc00',
        textPrimary: '#f2e4d4', textDim: '#966c55', border: '#3d180c', scanline: 0.45,
      },
    },
    {
      id: 'redline', label: 'REDLINE', title: 'REDLINE_OPS', swatch: '#ff2a55', metaColor: '#09090b',
      vars: {
        bgPrimary: '#09090b', bgSecondary: '#121217', bgTerminal: '#0d0d12',
        cyan: '#ff2a55', magenta: '#ff6b35', green: '#2ee6a6', yellow: '#ffb000',
        textPrimary: '#e6e8ec', textDim: '#73778c', border: '#24242f', scanline: 0.25,
      },
    },
    {
      id: 'amber', label: 'AMBER', title: 'AMBER_PHRACK', swatch: '#ffb000', metaColor: '#0c0906',
      vars: {
        bgPrimary: '#0c0906', bgSecondary: '#16110b', bgTerminal: '#110d08',
        cyan: '#ffb000', magenta: '#ff6a00', green: '#ffd24d', yellow: '#ffe680',
        textPrimary: '#f0dfc4', textDim: '#8a7356', border: '#2b2116', scanline: 0.85,
      },
    },
    {
      id: 'green', label: 'GREEN', title: 'KERNEL_GREEN', swatch: '#00e65c', metaColor: '#050a06',
      vars: {
        bgPrimary: '#050a06', bgSecondary: '#0a140c', bgTerminal: '#08100a',
        cyan: '#00e65c', magenta: '#8aff80', green: '#39ff7a', yellow: '#c8ff4d',
        textPrimary: '#cde3d3', textDim: '#557a5f', border: '#16301d', scanline: 0.55,
      },
    },
    {
      id: 'disasm', label: 'DISASM', title: 'DISASM_SLATE', swatch: '#58a6ff', metaColor: '#0d1117',
      vars: {
        bgPrimary: '#0d1117', bgSecondary: '#161b22', bgTerminal: '#11161d',
        cyan: '#58a6ff', magenta: '#f778ba', green: '#3fb950', yellow: '#d29922',
        textPrimary: '#c9d1d9', textDim: '#768390', border: '#30363d', scanline: 0,
      },
    },
    {
      id: 'dossier', label: 'DOSSIER', title: 'DECLASSIFIED_DOSSIER', swatch: '#b91c1c', metaColor: '#f4f1ea',
      vars: {
        bgPrimary: '#f4f1ea', bgSecondary: '#eae5da', bgTerminal: '#fbf9f4',
        cyan: '#b91c1c', magenta: '#7f1d1d', green: '#1d4ed8', yellow: '#9a5b04',
        textPrimary: '#1a1917', textDim: '#615c53', border: '#cfc8b8', scanline: 0,
      },
    },
  ];

  const SCRUB_CSS_VARS = [
    '--bg-primary', '--bg-secondary', '--bg-terminal',
    '--neon-cyan', '--neon-magenta', '--neon-green', '--neon-yellow',
    '--text-primary', '--text-dim', '--border-color',
    '--accent-rgb', '--ok-rgb', '--pin-rgb',
    '--surface-rgba', '--fab-rgba', '--code-btn-rgba', '--scanline-opacity',
  ];

  function hexToRgb(hex) {
    const h = hex.replace('#', '');
    return [
      parseInt(h.slice(0, 2), 16),
      parseInt(h.slice(2, 4), 16),
      parseInt(h.slice(4, 6), 16),
    ];
  }

  function lerpRgb(hexA, hexB, t) {
    const a = hexToRgb(hexA);
    const b = hexToRgb(hexB);
    return [
      Math.round(a[0] + (b[0] - a[0]) * t),
      Math.round(a[1] + (b[1] - a[1]) * t),
      Math.round(a[2] + (b[2] - a[2]) * t),
    ];
  }

  function rgbStr(rgb) {
    return `rgb(${rgb[0]}, ${rgb[1]}, ${rgb[2]})`;
  }

  function rgbaStr(rgb, a) {
    return `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${a})`;
  }

  function loadStore(key, fallback) {
    try {
      const raw = window.localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch (e) {
      return fallback;
    }
  }

  function saveStore(key, value) {
    try {
      window.localStorage.setItem(key, JSON.stringify(value));
    } catch (e) {}
  }

  function slugifyHeading(text) {
    return (
      String(text || '')
        .toLowerCase()
        .replace(/—/g, '--')
        .replace(/:/g, '--')
        .replace(/[^\w\s-]/g, '')
        .replace(/\s+/g, '-')
        .replace(/-+/g, '-')
        .replace(/^-|-$/g, '') || 'section'
    );
  }

  function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = String(text == null ? '' : text);
    return div.innerHTML;
  }

  async function copyToClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (e) {}
    }
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.left = '-9999px';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch (e) {
      return false;
    }
  }

  class ReaderController {
    constructor() {
      this.activeSlug = null;
      this.activeTitle = '';
      this.scrollEl = null;
      this.articleEl = null;
      this.bodyEl = null;
      this.headings = [];
      this.tocItems = [];
      this.isStaticMirror = false;
      this.totalWords = 0;
      this.totalMinutes = 1;
      this.scrollTimer = null;
      this.toastTimer = null;
      this.themeAnimTimer = null;
      this.boundScroll = null;
      this.boundKeydown = null;
      this.boundDocClick = null;

      this.prefs = Object.assign(
        { font: 'mono', size: 100, theme: 'neon' },
        loadStore(PREFS_KEY, {})
      );

      this.setTheme(this.prefs.theme, { silent: true, animate: false });

      this.ui = {
        topbar: null,
        progressFill: null,
        chapterLabel: null,
        percentLabel: null,
        pinBtn: null,
        tocBtn: null,
        shareBtn: null,
        fontBtn: null,
        fabWrap: null,
        fabToc: null,
        fabPin: null,
        fabTop: null,
        drawerBackdrop: null,
        drawer: null,
        drawerList: null,
        drawerMeta: null,
        drawerPinJump: null,
        sharePopover: null,
        fontPopover: null,
        toast: null,
      };
    }

    getSavedState(slug) {
      if (!slug) return null;
      const store = loadStore(STORAGE_KEY, {});
      return store[slug] || null;
    }

    updateSavedState(slug, patch) {
      if (!slug) return;
      const store = loadStore(STORAGE_KEY, {});
      const prev = store[slug] || {};
      store[slug] = Object.assign({}, prev, patch, { updatedAt: Date.now() });
      saveStore(STORAGE_KEY, store);
    }

    clearSavedState(slug, mode) {
      if (!slug) return;
      const store = loadStore(STORAGE_KEY, {});
      if (!store[slug]) return;
      if (mode === 'bookmark') {
        delete store[slug].bookmark;
      } else if (mode === 'progress') {
        delete store[slug].scrollTop;
        delete store[slug].percent;
        delete store[slug].headingId;
        delete store[slug].headingText;
      } else {
        delete store[slug];
      }
      if (store[slug] && !store[slug].bookmark && !store[slug].percent) {
        delete store[slug];
      }
      saveStore(STORAGE_KEY, store);
    }

    getSavedBadge(slug) {
      const st = this.getSavedState(slug);
      if (!st) return '';
      if (st.bookmark) {
        return `<span class="reading-badge reading-badge-pin">★ PINNED (${st.bookmark.percent || 0}%)</span>`;
      }
      if (st.percent && st.percent >= 5 && st.percent < 97) {
        return `<span class="reading-badge">RESUME ${st.percent}%</span>`;
      }
      return '';
    }

    getCanonicalUrl(hashId) {
      const base = this.activeSlug
        ? `${SITE_ORIGIN}/p/${encodeURIComponent(this.activeSlug)}/`
        : window.location.href.split('#')[0];
      return hashId ? `${base}#${encodeURIComponent(hashId)}` : base;
    }

    showToast(message) {
      if (!this.ui.toast) {
        const el = document.createElement('div');
        el.className = 'reader-toast';
        el.setAttribute('role', 'status');
        el.setAttribute('aria-live', 'polite');
        document.body.appendChild(el);
        this.ui.toast = el;
      }
      this.ui.toast.textContent = message;
      this.ui.toast.classList.add('visible');
      if (this.toastTimer) clearTimeout(this.toastTimer);
      this.toastTimer = setTimeout(() => {
        if (this.ui.toast) this.ui.toast.classList.remove('visible');
      }, 2200);
    }

    getThemes() {
      return THEMES.slice();
    }

    getTheme() {
      return this.prefs.theme || 'neon';
    }

    clearScrubVars() {
      const root = document.documentElement;
      root.classList.remove('o32-theme-scrubbing');
      SCRUB_CSS_VARS.forEach((prop) => root.style.removeProperty(prop));
    }

    applyBlendedTheme(rawPos, sourceInput) {
      const clamped = Math.max(0, Math.min(THEMES.length - 1, rawPos));
      const i0 = Math.floor(clamped);
      const i1 = Math.min(THEMES.length - 1, i0 + 1);
      const t = clamped - i0;
      const a = THEMES[i0].vars;
      const b = THEMES[i1].vars;
      const root = document.documentElement;

      root.classList.add('o32-theme-scrubbing');
      const bgP = lerpRgb(a.bgPrimary, b.bgPrimary, t);
      const bgS = lerpRgb(a.bgSecondary, b.bgSecondary, t);
      const bgT = lerpRgb(a.bgTerminal, b.bgTerminal, t);
      const cyan = lerpRgb(a.cyan, b.cyan, t);
      const mag = lerpRgb(a.magenta, b.magenta, t);
      const grn = lerpRgb(a.green, b.green, t);
      const yel = lerpRgb(a.yellow, b.yellow, t);
      const txtP = lerpRgb(a.textPrimary, b.textPrimary, t);
      const txtD = lerpRgb(a.textDim, b.textDim, t);
      const brd = lerpRgb(a.border, b.border, t);
      const scan = (a.scanline + (b.scanline - a.scanline) * t).toFixed(3);

      root.style.setProperty('--bg-primary', rgbStr(bgP));
      root.style.setProperty('--bg-secondary', rgbStr(bgS));
      root.style.setProperty('--bg-terminal', rgbStr(bgT));
      root.style.setProperty('--neon-cyan', rgbStr(cyan));
      root.style.setProperty('--neon-magenta', rgbStr(mag));
      root.style.setProperty('--neon-green', rgbStr(grn));
      root.style.setProperty('--neon-yellow', rgbStr(yel));
      root.style.setProperty('--text-primary', rgbStr(txtP));
      root.style.setProperty('--text-dim', rgbStr(txtD));
      root.style.setProperty('--border-color', rgbStr(brd));
      root.style.setProperty('--accent-rgb', `${cyan[0]}, ${cyan[1]}, ${cyan[2]}`);
      root.style.setProperty('--ok-rgb', `${grn[0]}, ${grn[1]}, ${grn[2]}`);
      root.style.setProperty('--pin-rgb', `${yel[0]}, ${yel[1]}, ${yel[2]}`);
      root.style.setProperty('--surface-rgba', rgbaStr(bgT, 0.96));
      root.style.setProperty('--fab-rgba', rgbaStr(bgT, 0.95));
      root.style.setProperty('--code-btn-rgba', rgbaStr(bgT, 0.93));
      root.style.setProperty('--scanline-opacity', scan);

      // Update nearest data-theme for structural styles (glitch/code) without snapping colors
      const nearest = THEMES[Math.round(clamped)];
      if (nearest.id === 'neon') root.removeAttribute('data-theme');
      else root.setAttribute('data-theme', nearest.id);

      document.querySelectorAll('[data-theme-range]').forEach((input) => {
        if (input !== sourceInput) input.value = clamped.toFixed(2);
      });
    }

    setTheme(themeId, opts = {}) {
      const idxFound = THEMES.findIndex((t) => t.id === String(themeId || '').toLowerCase());
      const idx = idxFound >= 0 ? idxFound : 0;
      const found = THEMES[idx];
      const root = document.documentElement;
      const wasScrubbing = root.classList.contains('o32-theme-scrubbing');
      const prevTheme = this.prefs.theme;

      if (opts.animate !== false && (wasScrubbing || (prevTheme && prevTheme !== found.id))) {
        if (!root.classList.contains('o32-theme-animating')) {
          root.classList.add('o32-theme-animating');
          void root.offsetHeight;
        }
        if (this.themeAnimTimer) clearTimeout(this.themeAnimTimer);
        this.themeAnimTimer = setTimeout(() => {
          root.classList.remove('o32-theme-animating');
        }, 800);
      }

      this.clearScrubVars();

      this.prefs.theme = found.id;
      if (found.id === 'neon') {
        root.removeAttribute('data-theme');
      } else {
        root.setAttribute('data-theme', found.id);
      }
      const metaTheme = document.querySelector('meta[name="theme-color"]');
      if (metaTheme) metaTheme.setAttribute('content', found.metaColor);

      this.syncThemeControls(found, idx, opts.sourceInput || null);

      saveStore(PREFS_KEY, this.prefs);
      if (!opts.silent) {
        this.showToast(`// THEME: ${found.title}`);
      }
      return found;
    }

    animateSliderTo(targetIdx) {
      const inputs = Array.from(document.querySelectorAll('[data-theme-range]'));
      if (!inputs.length) return;
      const startVals = inputs.map((el) => parseFloat(el.value));
      const startTime = performance.now();
      const duration = 360;
      const step = (now) => {
        const p = Math.min(1, (now - startTime) / duration);
        const eased = 1 - Math.pow(1 - p, 3);
        inputs.forEach((el, i) => {
          const v = startVals[i] + (targetIdx - startVals[i]) * eased;
          el.value = p < 1 ? v.toFixed(2) : String(targetIdx);
        });
        if (p < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    }

    syncThemeControls(found, idx, skipInput) {
      if (!found) {
        const i = THEMES.findIndex((t) => t.id === this.getTheme());
        idx = i >= 0 ? i : 0;
        found = THEMES[idx];
      }
      document.querySelectorAll('[data-theme-range]').forEach((input) => {
        if (input === skipInput) return;
        if (Math.abs(parseFloat(input.value) - idx) > 0.001) {
          input.value = String(idx);
        }
      });
    }

    buildThemeSliderHtml() {
      const i = THEMES.findIndex((t) => t.id === this.getTheme());
      const idx = i >= 0 ? i : 0;
      return `<input type="range" class="o32-theme-range" data-theme-range min="0" max="${THEMES.length - 1}" step="0.01" value="${idx}" aria-label="Theme slider">`;
    }

    bindThemeSlider(container) {
      const range = container.querySelector('[data-theme-range]');
      if (!range) return;
      let dragging = false;
      let inputCount = 0;

      range.addEventListener('pointerdown', () => {
        dragging = true;
        inputCount = 0;
      });
      const endDrag = () => {
        dragging = false;
      };
      range.addEventListener('pointerup', endDrag);
      range.addEventListener('pointercancel', endDrag);

      range.addEventListener('input', (e) => {
        e.stopPropagation();
        inputCount++;
        const raw = parseFloat(range.value);
        if (!Number.isFinite(raw)) return;
        // Continuous drag (multiple input frames): smoothly blend colors live between themes
        if (dragging && inputCount > 1) {
          this.applyBlendedTheme(raw, range);
        } else {
          // Single click/keyboard step on bar: trigger lush 0.75s CSS crossfade to target stop
          const idx = Math.max(0, Math.min(THEMES.length - 1, Math.round(raw)));
          this.setTheme(THEMES[idx].id, { silent: true, animate: true, sourceInput: range });
        }
      });

      range.addEventListener('change', (e) => {
        e.stopPropagation();
        const raw = parseFloat(range.value);
        const idx = Math.max(0, Math.min(THEMES.length - 1, Math.round(Number.isFinite(raw) ? raw : 0)));
        this.setTheme(THEMES[idx].id, { silent: true, animate: true, sourceInput: range });
        this.animateSliderTo(idx);
      });
    }

    mountHeaderThemeBar() {
      const header = document.querySelector('.header');
      if (!header || header.querySelector('.o32-theme-bar')) return;
      const bar = document.createElement('div');
      bar.className = 'o32-theme-bar';
      bar.innerHTML = this.buildThemeSliderHtml();
      this.bindThemeSlider(bar);
      header.appendChild(bar);
    }

    applyPrefs() {
      if (!this.articleEl) return;
      this.articleEl.classList.toggle('reader-font-sans', this.prefs.font === 'sans');
      this.articleEl.style.setProperty('--reader-scale', `${this.prefs.size}%`);
      if (this.ui.fontPopover) {
        const monoBtn = this.ui.fontPopover.querySelector('[data-font="mono"]');
        const sansBtn = this.ui.fontPopover.querySelector('[data-font="sans"]');
        const sizeLabel = this.ui.fontPopover.querySelector('.reader-size-val');
        if (monoBtn) monoBtn.classList.toggle('active', this.prefs.font === 'mono');
        if (sansBtn) sansBtn.classList.toggle('active', this.prefs.font === 'sans');
        if (sizeLabel) sizeLabel.textContent = `${this.prefs.size}%`;
      }
      this.syncThemeControls();
      saveStore(PREFS_KEY, this.prefs);
    }

    destroy() {
      if (this.scrollEl && this.boundScroll) {
        this.scrollEl.removeEventListener('scroll', this.boundScroll);
      }
      if (this.boundKeydown) {
        document.removeEventListener('keydown', this.boundKeydown);
      }
      if (this.boundDocClick) {
        document.removeEventListener('click', this.boundDocClick);
      }
      if (this.scrollTimer) clearTimeout(this.scrollTimer);
      this.closePopovers();
      this.closeDrawer();

      if (this.ui.topbar && this.ui.topbar.parentNode) this.ui.topbar.remove();
      if (this.ui.fabWrap && this.ui.fabWrap.parentNode) this.ui.fabWrap.remove();
      if (this.ui.drawerBackdrop && this.ui.drawerBackdrop.parentNode) this.ui.drawerBackdrop.remove();
      if (this.ui.drawer && this.ui.drawer.parentNode) this.ui.drawer.remove();

      const oldClose = this.scrollEl ? this.scrollEl.querySelector('.modal-close') : null;
      if (oldClose) oldClose.classList.remove('reader-hidden-close');

      this.headings = [];
      this.tocItems = [];
      this.activeSlug = null;
    }

    attach(opts = {}) {
      this.destroy();

      const modalContent = opts.modalContent || document.querySelector('.modal.active .modal-content') || document.querySelector('.modal-content');
      const article = opts.article || (modalContent ? modalContent.querySelector('.post-article') : null);
      const body = article ? article.querySelector('.post-body') : null;
      if (!modalContent || !article || !body) return;

      this.scrollEl = modalContent;
      this.articleEl = article;
      this.bodyEl = body;
      this.isStaticMirror = Boolean(opts.isStaticMirror);

      // Determine slug & title
      const pathMatch = window.location.pathname.match(/^\/p\/([^\/]+)/);
      this.activeSlug = opts.slug || (pathMatch ? decodeURIComponent(pathMatch[1]) : 'post');
      const h1 = article.querySelector('h1');
      this.activeTitle = opts.title || (h1 ? h1.textContent.trim() : document.title);

      // 1. Word count & reading time
      const plainText = (body.textContent || '').trim();
      this.totalWords = plainText ? plainText.split(/\s+/).length : 0;
      this.totalMinutes = Math.max(1, Math.round(this.totalWords / 220));
      this.injectReadingMeta();

      // 2. Headings + deterministic IDs + anchor copy links
      this.prepareHeadings();

      // 3. Code block [ COPY ] buttons
      this.enhanceCodeBlocks();

      // 4. End-of-post Share bar
      this.injectBottomShareBar();

      // 5. Sticky reader top bar + floating buttons + TOC drawer
      this.buildReaderChrome(opts.onClose);

      // 6. Apply saved typography prefs
      this.applyPrefs();

      // 7. Restore resume banner or jump to URL hash
      this.handleInitialPosition();

      // 8. Bind scroll, keyboard, and popover dismiss events
      this.bindEvents();
      this.onScroll();
    }

    injectReadingMeta() {
      const meta = this.articleEl.querySelector('.post-meta');
      if (!meta || meta.querySelector('.reader-meta-time')) return;
      const span = document.createElement('span');
      span.className = 'reader-meta-time';
      span.textContent = ` | ~${this.totalMinutes} MIN READ (${this.totalWords.toLocaleString()} WORDS)`;
      meta.appendChild(span);
    }

    prepareHeadings() {
      const nodes = Array.from(this.bodyEl.querySelectorAll('h1, h2, h3'));
      const seen = new Map();
      this.headings = [];

      nodes.forEach((el) => {
        // Clone text without existing anchor button
        const clone = el.cloneNode(true);
        clone.querySelectorAll('.heading-anchor').forEach((n) => n.remove());
        const rawText = clone.textContent.trim();
        if (!rawText) return;

        let id = el.getAttribute('id');
        if (!id) {
          id = slugifyHeading(rawText);
        }
        if (seen.has(id)) {
          const count = seen.get(id) + 1;
          seen.set(id, count);
          id = `${id}-${count}`;
        } else {
          seen.set(id, 1);
        }
        el.setAttribute('id', id);

        if (!el.querySelector('.heading-anchor')) {
          const a = document.createElement('button');
          a.type = 'button';
          a.className = 'heading-anchor';
          a.setAttribute('aria-label', `Copy link to ${rawText}`);
          a.setAttribute('title', 'Copy direct link to section');
          a.textContent = '#';
          a.addEventListener('click', async (e) => {
            e.preventDefault();
            e.stopPropagation();
            const url = this.getCanonicalUrl(id);
            try {
              window.history.replaceState(window.history.state, '', `${window.location.pathname}#${id}`);
            } catch (err) {}
            const ok = await copyToClipboard(url);
            this.showToast(ok ? '// SECTION LINK COPIED' : '// COPY FAILED');
          });
          el.appendChild(a);
        }

        const level = parseInt(el.tagName.substring(1), 10);
        this.headings.push({ el, id, text: rawText, level });
      });
    }

    enhanceCodeBlocks() {
      const blocks = Array.from(this.bodyEl.querySelectorAll('pre'));
      blocks.forEach((pre) => {
        if (pre.parentElement && pre.parentElement.classList.contains('code-block-wrap')) return;
        const wrap = document.createElement('div');
        wrap.className = 'code-block-wrap';
        pre.parentNode.insertBefore(wrap, pre);
        wrap.appendChild(pre);

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'code-copy-btn';
        btn.textContent = '[ COPY ]';
        btn.setAttribute('aria-label', 'Copy code snippet');
        btn.addEventListener('click', async (e) => {
          e.stopPropagation();
          const codeEl = pre.querySelector('code');
          const text = codeEl ? codeEl.innerText : pre.innerText;
          const ok = await copyToClipboard(text);
          btn.textContent = ok ? '[ COPIED ]' : '[ ERR ]';
          btn.classList.toggle('copied', ok);
          setTimeout(() => {
            btn.textContent = '[ COPY ]';
            btn.classList.remove('copied');
          }, 1600);
        });
        wrap.appendChild(btn);
      });
    }

    getShareLinks(hashId) {
      const url = this.getCanonicalUrl(hashId);
      const encUrl = encodeURIComponent(url);
      const encTitle = encodeURIComponent(this.activeTitle);
      return {
        url,
        x: `https://twitter.com/intent/tweet?text=${encTitle}&url=${encUrl}`,
        reddit: `https://www.reddit.com/submit?url=${encUrl}&title=${encTitle}`,
        hn: `https://news.ycombinator.com/submitlink?u=${encUrl}&t=${encTitle}`,
        linkedin: `https://www.linkedin.com/sharing/share-offsite/?url=${encUrl}`,
      };
    }

    injectBottomShareBar() {
      const existing = this.articleEl.querySelector('.reader-share-footer');
      if (existing) existing.remove();

      const links = this.getShareLinks();
      const box = document.createElement('div');
      box.className = 'reader-share-footer';
      box.innerHTML = `
        <div class="reader-share-footer-label">// TRANSMIT_RESEARCH // SHARE THIS POST</div>
        <div class="reader-share-footer-actions">
          <button type="button" class="reader-chip" data-share="copy">[ COPY LINK ]</button>
          <a class="reader-chip" href="${links.x}" target="_blank" rel="noopener noreferrer">[ X / TWITTER ]</a>
          <a class="reader-chip" href="${links.reddit}" target="_blank" rel="noopener noreferrer">[ REDDIT ]</a>
          <a class="reader-chip" href="${links.hn}" target="_blank" rel="noopener noreferrer">[ HACKER NEWS ]</a>
          <a class="reader-chip" href="${links.linkedin}" target="_blank" rel="noopener noreferrer">[ LINKEDIN ]</a>
          ${navigator.share ? '<button type="button" class="reader-chip" data-share="native">[ MORE... ]</button>' : ''}
        </div>
      `;

      const copyBtn = box.querySelector('[data-share="copy"]');
      if (copyBtn) {
        copyBtn.addEventListener('click', async () => {
          const ok = await copyToClipboard(links.url);
          this.showToast(ok ? '// POST URL COPIED TO CLIPBOARD' : '// COPY FAILED');
        });
      }
      const nativeBtn = box.querySelector('[data-share="native"]');
      if (nativeBtn && navigator.share) {
        nativeBtn.addEventListener('click', async () => {
          try {
            await navigator.share({ title: this.activeTitle, url: links.url });
          } catch (e) {}
        });
      }

      this.bodyEl.appendChild(box);
    }

    buildReaderChrome(onClose) {
      const oldClose = this.scrollEl.querySelector('.modal-close');
      if (oldClose) oldClose.classList.add('reader-hidden-close');

      const hasToc = this.headings.length > 0;
      const saved = this.getSavedState(this.activeSlug);
      const isPinned = Boolean(saved && saved.bookmark);

      // 1. Sticky Top Toolbar inside .modal-content
      const topbar = document.createElement('div');
      topbar.className = 'reader-topbar';
      topbar.innerHTML = `
        <div class="reader-topbar-left">
          <span class="reader-topbar-percent">0%</span>
          <span class="reader-topbar-chapter" title="${escapeHtml(this.activeTitle)}">${escapeHtml(this.activeTitle)}</span>
        </div>
        <div class="reader-topbar-actions">
          ${hasToc ? '<button type="button" class="reader-btn" data-action="toc" title="Table of Contents (T)">[ TOC ]</button>' : ''}
          <button type="button" class="reader-btn${isPinned ? ' active-pin' : ''}" data-action="pin" title="Bookmark current position (B)">${isPinned ? '[ ★ PINNED ]' : '[ ☆ PIN ]'}</button>
          <button type="button" class="reader-btn" data-action="share" title="Share this post">[ SHARE ]</button>
          <button type="button" class="reader-btn" data-action="font" title="Reading font & size">[ Aa ]</button>
          ${this.isStaticMirror
            ? '<a class="reader-btn reader-btn-close" href="/" aria-label="Back to terminal">[ X ]</a>'
            : '<button type="button" class="reader-btn reader-btn-close" data-action="close" aria-label="Close modal">[ X ]</button>'}
        </div>
        <div class="reader-progress-track"><div class="reader-progress-fill"></div></div>
      `;

      // Share popover anchored to topbar
      const links = this.getShareLinks();
      const sharePopover = document.createElement('div');
      sharePopover.className = 'reader-popover reader-share-popover';
      sharePopover.innerHTML = `
        <div class="reader-popover-title">// SHARE_INTEL</div>
        <button type="button" class="reader-popover-item" data-share="copy-post">Copy Post URL</button>
        <button type="button" class="reader-popover-item" data-share="copy-section">Copy Current Section URL</button>
        <a class="reader-popover-item" href="${links.x}" target="_blank" rel="noopener noreferrer">Share on X / Twitter</a>
        <a class="reader-popover-item" href="${links.reddit}" target="_blank" rel="noopener noreferrer">Submit to Reddit</a>
        <a class="reader-popover-item" href="${links.hn}" target="_blank" rel="noopener noreferrer">Submit to Hacker News</a>
        <a class="reader-popover-item" href="${links.linkedin}" target="_blank" rel="noopener noreferrer">Share on LinkedIn</a>
        ${navigator.share ? '<button type="button" class="reader-popover-item" data-share="native">System Share Sheet...</button>' : ''}
      `;
      topbar.appendChild(sharePopover);

      // Font, size & theme popover anchored to topbar
      const fontPopover = document.createElement('div');
      fontPopover.className = 'reader-popover reader-font-popover';
      fontPopover.innerHTML = `
        <div class="reader-popover-title">// READER_DISPLAY</div>
        <div class="reader-font-row">
          <button type="button" class="reader-chip" data-font="mono">MONO</button>
          <button type="button" class="reader-chip" data-font="sans">CLEAN SANS</button>
        </div>
        <div class="reader-size-row">
          <button type="button" class="reader-chip" data-size="-10">A-</button>
          <span class="reader-size-val">${this.prefs.size}%</span>
          <button type="button" class="reader-chip" data-size="10">A+</button>
        </div>
        <div class="reader-popover-divider"></div>
        <div class="reader-theme-slider-box">${this.buildThemeSliderHtml()}</div>
      `;
      this.bindThemeSlider(fontPopover);
      topbar.appendChild(fontPopover);

      this.scrollEl.insertBefore(topbar, this.scrollEl.firstChild);

      this.ui.topbar = topbar;
      this.ui.progressFill = topbar.querySelector('.reader-progress-fill');
      this.ui.chapterLabel = topbar.querySelector('.reader-topbar-chapter');
      this.ui.percentLabel = topbar.querySelector('.reader-topbar-percent');
      this.ui.pinBtn = topbar.querySelector('[data-action="pin"]');
      this.ui.tocBtn = topbar.querySelector('[data-action="toc"]');
      this.ui.shareBtn = topbar.querySelector('[data-action="share"]');
      this.ui.fontBtn = topbar.querySelector('[data-action="font"]');
      this.ui.sharePopover = sharePopover;
      this.ui.fontPopover = fontPopover;

      // Topbar button handlers
      const closeBtn = topbar.querySelector('[data-action="close"]');
      if (closeBtn) {
        closeBtn.addEventListener('click', () => {
          if (typeof onClose === 'function') onClose();
          else if (window.Offensive32Blog) window.Offensive32Blog.closeModal();
        });
      }
      if (this.ui.tocBtn) {
        this.ui.tocBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          this.closePopovers();
          this.toggleDrawer();
        });
      }
      this.ui.pinBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        this.toggleBookmarkPin();
      });
      this.ui.shareBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        const wasOpen = sharePopover.classList.contains('open');
        this.closePopovers();
        if (!wasOpen) sharePopover.classList.add('open');
      });
      this.ui.fontBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        const wasOpen = fontPopover.classList.contains('open');
        this.closePopovers();
        if (!wasOpen) fontPopover.classList.add('open');
      });

      // Share popover actions
      sharePopover.addEventListener('click', async (e) => {
        const btn = e.target.closest('[data-share]');
        if (!btn) return;
        const type = btn.getAttribute('data-share');
        if (type === 'copy-post') {
          const ok = await copyToClipboard(this.getCanonicalUrl());
          this.showToast(ok ? '// POST URL COPIED' : '// COPY FAILED');
        } else if (type === 'copy-section') {
          const cur = this.getCurrentHeading();
          const ok = await copyToClipboard(this.getCanonicalUrl(cur ? cur.id : null));
          this.showToast(ok ? '// SECTION URL COPIED' : '// COPY FAILED');
        } else if (type === 'native' && navigator.share) {
          try {
            await navigator.share({ title: this.activeTitle, url: this.getCanonicalUrl() });
          } catch (err) {}
        }
        this.closePopovers();
      });

      // Font & size popover actions
      fontPopover.addEventListener('click', (e) => {
        e.stopPropagation();
        const fontBtn = e.target.closest('[data-font]');
        if (fontBtn) {
          this.prefs.font = fontBtn.getAttribute('data-font');
          this.applyPrefs();
          return;
        }
        const sizeBtn = e.target.closest('[data-size]');
        if (sizeBtn) {
          const delta = parseInt(sizeBtn.getAttribute('data-size'), 10);
          this.prefs.size = Math.max(85, Math.min(130, this.prefs.size + delta));
          this.applyPrefs();
        }
      });

      // 2. Floating Action Buttons (bottom-right)
      const fabWrap = document.createElement('div');
      fabWrap.className = 'reader-fab-cluster';
      fabWrap.innerHTML = `
        <button type="button" class="reader-fab reader-fab-top" aria-label="Scroll to top" title="Back to top">↑</button>
        <button type="button" class="reader-fab reader-fab-pin${isPinned ? ' active-pin' : ''}" aria-label="Bookmark position" title="Bookmark / Resume spot (B)">${isPinned ? '★' : '☆'}</button>
        ${hasToc ? '<button type="button" class="reader-fab reader-fab-toc" aria-label="Open Table of Contents" title="Table of Contents (T)">☰ TOC</button>' : ''}
      `;
      document.body.appendChild(fabWrap);

      this.ui.fabWrap = fabWrap;
      this.ui.fabTop = fabWrap.querySelector('.reader-fab-top');
      this.ui.fabPin = fabWrap.querySelector('.reader-fab-pin');
      this.ui.fabToc = fabWrap.querySelector('.reader-fab-toc');

      this.ui.fabTop.addEventListener('click', (e) => {
        e.stopPropagation();
        this.scrollEl.scrollTo({ top: 0, behavior: 'smooth' });
      });
      this.ui.fabPin.addEventListener('click', (e) => {
        e.stopPropagation();
        this.toggleBookmarkPin();
      });
      if (this.ui.fabToc) {
        this.ui.fabToc.addEventListener('click', (e) => {
          e.stopPropagation();
          this.closePopovers();
          this.toggleDrawer();
        });
      }

      // 3. Slide-Out TOC Drawer
      if (hasToc) {
        const backdrop = document.createElement('div');
        backdrop.className = 'reader-drawer-backdrop';
        backdrop.addEventListener('click', () => this.closeDrawer());

        const drawer = document.createElement('aside');
        drawer.className = 'reader-toc-drawer';
        drawer.setAttribute('aria-label', 'Table of Contents');
        drawer.innerHTML = `
          <div class="reader-drawer-header">
            <div>
              <div class="reader-drawer-title">// TABLE_OF_CONTENTS</div>
              <div class="reader-drawer-meta">0% READ • ~${this.totalMinutes} MIN LEFT</div>
            </div>
            <button type="button" class="reader-btn reader-btn-close" data-drawer-close aria-label="Close TOC">[ X ]</button>
          </div>
          <div class="reader-drawer-pin-slot"></div>
          <nav class="reader-toc-list"></nav>
        `;

        drawer.querySelector('[data-drawer-close]').addEventListener('click', () => this.closeDrawer());

        const list = drawer.querySelector('.reader-toc-list');
        this.tocItems = this.headings.map((h) => {
          const item = document.createElement('button');
          item.type = 'button';
          item.className = `reader-toc-item level-${h.level}`;
          item.setAttribute('data-target-id', h.id);
          item.textContent = h.text;
          item.addEventListener('click', () => {
            this.scrollToHeading(h.id);
            this.closeDrawer();
          });
          list.appendChild(item);
          return { id: h.id, el: item };
        });

        document.body.appendChild(backdrop);
        document.body.appendChild(drawer);

        this.ui.drawerBackdrop = backdrop;
        this.ui.drawer = drawer;
        this.ui.drawerList = list;
        this.ui.drawerMeta = drawer.querySelector('.reader-drawer-meta');
        this.ui.drawerPinJump = drawer.querySelector('.reader-drawer-pin-slot');
        this.refreshDrawerPinSlot();
      }
    }

    refreshPinUI() {
      const saved = this.getSavedState(this.activeSlug);
      const isPinned = Boolean(saved && saved.bookmark);
      if (this.ui.pinBtn) {
        this.ui.pinBtn.classList.toggle('active-pin', isPinned);
        this.ui.pinBtn.textContent = isPinned ? '[ ★ PINNED ]' : '[ ☆ PIN ]';
      }
      if (this.ui.fabPin) {
        this.ui.fabPin.classList.toggle('active-pin', isPinned);
        this.ui.fabPin.textContent = isPinned ? '★' : '☆';
      }
      this.refreshDrawerPinSlot();
    }

    refreshDrawerPinSlot() {
      if (!this.ui.drawerPinJump) return;
      const saved = this.getSavedState(this.activeSlug);
      if (!saved || !saved.bookmark) {
        this.ui.drawerPinJump.innerHTML = '';
        return;
      }
      const bm = saved.bookmark;
      this.ui.drawerPinJump.innerHTML = `
        <div class="reader-drawer-pin-card">
          <div class="reader-drawer-pin-label">★ BOOKMARKED (${bm.percent}%)</div>
          <div class="reader-drawer-pin-text">${escapeHtml(bm.headingText || this.activeTitle)}</div>
          <div class="reader-drawer-pin-btns">
            <button type="button" class="reader-chip" data-pin-jump>[ JUMP ]</button>
            <button type="button" class="reader-chip" data-pin-clear>[ CLEAR ]</button>
          </div>
        </div>
      `;
      this.ui.drawerPinJump.querySelector('[data-pin-jump]').addEventListener('click', () => {
        this.scrollEl.scrollTo({ top: bm.scrollTop, behavior: 'smooth' });
        this.closeDrawer();
      });
      this.ui.drawerPinJump.querySelector('[data-pin-clear]').addEventListener('click', () => {
        this.clearSavedState(this.activeSlug, 'bookmark');
        this.refreshPinUI();
        this.showToast('// BOOKMARK CLEARED');
      });
    }

    toggleBookmarkPin() {
      const maxScroll = Math.max(1, this.scrollEl.scrollHeight - this.scrollEl.clientHeight);
      const scrollTop = Math.round(this.scrollEl.scrollTop);
      const percent = Math.min(100, Math.max(0, Math.round((scrollTop / maxScroll) * 100)));
      const cur = this.getCurrentHeading();
      const saved = this.getSavedState(this.activeSlug);

      // If pinned within 120px of current spot, unpin; otherwise update pin to current spot
      if (saved && saved.bookmark && Math.abs(saved.bookmark.scrollTop - scrollTop) < 120) {
        this.clearSavedState(this.activeSlug, 'bookmark');
        this.refreshPinUI();
        this.showToast('// BOOKMARK REMOVED');
        return;
      }

      this.updateSavedState(this.activeSlug, {
        bookmark: {
          scrollTop,
          percent,
          headingId: cur ? cur.id : '',
          headingText: cur ? cur.text : this.activeTitle,
        },
      });
      this.refreshPinUI();
      this.showToast(`// ★ BOOKMARKED AT ${percent}%`);
    }

    handleInitialPosition() {
      // Remove any old resume banner
      const oldBanner = this.articleEl.querySelector('.reader-resume-banner');
      if (oldBanner) oldBanner.remove();

      // Priority 1: Direct URL hash anchor (#section-id)
      const hash = window.location.hash ? decodeURIComponent(window.location.hash.slice(1)) : '';
      if (hash && !hash.startsWith('post/')) {
        setTimeout(() => this.scrollToHeading(hash, 'auto'), 60);
        return;
      }

      // Priority 2: Saved manual bookmark or reading progress (>5% & <97%)
      const saved = this.getSavedState(this.activeSlug);
      if (!saved) {
        this.scrollEl.scrollTop = 0;
        return;
      }

      const target = saved.bookmark
        ? {
            label: 'BOOKMARK FOUND',
            scrollTop: saved.bookmark.scrollTop,
            percent: saved.bookmark.percent,
            headingText: saved.bookmark.headingText,
            isPin: true,
          }
        : saved.percent >= 5 && saved.percent < 97
        ? {
            label: 'SESSION RESTORED',
            scrollTop: saved.scrollTop,
            percent: saved.percent,
            headingText: saved.headingText,
            isPin: false,
          }
        : null;

      this.scrollEl.scrollTop = 0;
      if (!target) return;

      const meta = this.articleEl.querySelector('.post-meta');
      const banner = document.createElement('div');
      banner.className = 'reader-resume-banner';
      banner.innerHTML = `
        <div class="reader-resume-info">
          <span class="reader-resume-tag">// ${target.isPin ? '★ ' : ''}${target.label} (${target.percent}%)</span>
          <span class="reader-resume-section">${escapeHtml(target.headingText || this.activeTitle)}</span>
        </div>
        <div class="reader-resume-actions">
          <button type="button" class="reader-chip reader-chip-primary" data-resume>[ RESUME ]</button>
          <button type="button" class="reader-chip" data-dismiss>[ DISMISS ]</button>
        </div>
      `;

      banner.querySelector('[data-resume]').addEventListener('click', () => {
        this.scrollEl.scrollTo({ top: target.scrollTop, behavior: 'smooth' });
        banner.remove();
      });
      banner.querySelector('[data-dismiss]').addEventListener('click', () => {
        banner.remove();
      });

      if (meta && meta.parentNode) {
        meta.parentNode.insertBefore(banner, meta.nextSibling);
      } else {
        this.bodyEl.parentNode.insertBefore(banner, this.bodyEl);
      }
    }

    scrollToHeading(id, behavior = 'smooth') {
      const target = this.bodyEl.querySelector(`[id="${CSS.escape ? CSS.escape(id) : id}"]`);
      if (!target) return;
      const topbarHeight = this.ui.topbar ? this.ui.topbar.offsetHeight + 14 : 60;
      const containerRect = this.scrollEl.getBoundingClientRect();
      const targetRect = target.getBoundingClientRect();
      const offset = targetRect.top - containerRect.top + this.scrollEl.scrollTop - topbarHeight;
      this.scrollEl.scrollTo({ top: Math.max(0, offset), behavior });
    }

    getCurrentHeading() {
      if (!this.headings.length) return null;
      const topbarHeight = this.ui.topbar ? this.ui.topbar.offsetHeight + 28 : 80;
      const containerTop = this.scrollEl.getBoundingClientRect().top;
      let current = this.headings[0];
      for (let i = 0; i < this.headings.length; i++) {
        const rect = this.headings[i].el.getBoundingClientRect();
        if (rect.top - containerTop <= topbarHeight) {
          current = this.headings[i];
        } else {
          break;
        }
      }
      return current;
    }

    onScroll() {
      if (!this.scrollEl) return;
      const maxScroll = Math.max(1, this.scrollEl.scrollHeight - this.scrollEl.clientHeight);
      const scrollTop = this.scrollEl.scrollTop;
      const ratio = Math.min(1, Math.max(0, scrollTop / maxScroll));
      const percent = Math.round(ratio * 100);

      if (this.ui.progressFill) {
        this.ui.progressFill.style.width = `${percent}%`;
      }
      if (this.ui.percentLabel) {
        this.ui.percentLabel.textContent = `${percent}%`;
      }
      if (this.ui.fabTop) {
        this.ui.fabTop.classList.toggle('visible', scrollTop > 300);
      }

      const current = this.getCurrentHeading();
      if (this.ui.chapterLabel) {
        this.ui.chapterLabel.textContent = current ? current.text : this.activeTitle;
      }

      if (this.ui.drawerMeta) {
        const minsLeft = Math.max(0, Math.ceil(this.totalMinutes * (1 - ratio)));
        this.ui.drawerMeta.textContent =
          minsLeft > 0 ? `${percent}% READ • ~${minsLeft} MIN LEFT` : `${percent}% READ • COMPLETED`;
      }

      if (this.tocItems.length && current) {
        this.tocItems.forEach((item) => {
          const isActive = item.id === current.id;
          item.el.classList.toggle('active', isActive);
        });
      }

      // Throttled auto-save reading progress
      if (this.scrollTimer) clearTimeout(this.scrollTimer);
      this.scrollTimer = setTimeout(() => {
        if (!this.activeSlug) return;
        if (percent >= 5 && percent < 98) {
          this.updateSavedState(this.activeSlug, {
            scrollTop: Math.round(scrollTop),
            percent,
            headingId: current ? current.id : '',
            headingText: current ? current.text : this.activeTitle,
          });
        } else if (percent >= 98) {
          this.clearSavedState(this.activeSlug, 'progress');
        }
      }, 350);
    }

    toggleDrawer() {
      if (!this.ui.drawer) return;
      const open = !this.ui.drawer.classList.contains('open');
      this.ui.drawer.classList.toggle('open', open);
      if (this.ui.drawerBackdrop) this.ui.drawerBackdrop.classList.toggle('open', open);
      if (open && this.ui.drawerList) {
        const active = this.ui.drawerList.querySelector('.reader-toc-item.active');
        if (active) active.scrollIntoView({ block: 'nearest' });
      }
    }

    closeDrawer() {
      if (this.ui.drawer) this.ui.drawer.classList.remove('open');
      if (this.ui.drawerBackdrop) this.ui.drawerBackdrop.classList.remove('open');
    }

    closePopovers() {
      if (this.ui.sharePopover) this.ui.sharePopover.classList.remove('open');
      if (this.ui.fontPopover) this.ui.fontPopover.classList.remove('open');
    }

    bindEvents() {
      this.boundScroll = () => this.onScroll();
      this.scrollEl.addEventListener('scroll', this.boundScroll, { passive: true });

      this.boundDocClick = (e) => {
        if (
          this.ui.sharePopover &&
          this.ui.sharePopover.classList.contains('open') &&
          !e.target.closest('.reader-share-popover') &&
          !e.target.closest('[data-action="share"]')
        ) {
          this.ui.sharePopover.classList.remove('open');
        }
        if (
          this.ui.fontPopover &&
          this.ui.fontPopover.classList.contains('open') &&
          !e.target.closest('.reader-font-popover') &&
          !e.target.closest('[data-action="font"]')
        ) {
          this.ui.fontPopover.classList.remove('open');
        }
      };
      document.addEventListener('click', this.boundDocClick);

      this.boundKeydown = (e) => {
        const tag = (e.target && e.target.tagName) || '';
        if (tag === 'INPUT' || tag === 'TEXTAREA') return;

        if (e.key === 'Escape') {
          if (this.ui.drawer && this.ui.drawer.classList.contains('open')) {
            e.stopImmediatePropagation();
            this.closeDrawer();
            return;
          }
          if (
            (this.ui.sharePopover && this.ui.sharePopover.classList.contains('open')) ||
            (this.ui.fontPopover && this.ui.fontPopover.classList.contains('open'))
          ) {
            e.stopImmediatePropagation();
            this.closePopovers();
            return;
          }
        }

        if (e.key === 't' || e.key === 'T') {
          if (this.ui.drawer) {
            e.preventDefault();
            this.closePopovers();
            this.toggleDrawer();
          }
        } else if (e.key === 'b' || e.key === 'B') {
          e.preventDefault();
          this.toggleBookmarkPin();
        }
      };
      document.addEventListener('keydown', this.boundKeydown, true);
    }
  }

  window.O32Reader = new ReaderController();

  // Auto-init theme bar & static SEO mirror pages (/p/<slug>/) where Offensive32Blog SPA isn't loaded
  document.addEventListener('DOMContentLoaded', () => {
    window.O32Reader.mountHeaderThemeBar();
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        document.documentElement.classList.add('o32-theme-ready');
      });
    });
    const isSpaPage = Boolean(document.getElementById('post-modal'));
    if (!isSpaPage && document.querySelector('.modal.active .post-article .post-body')) {
      window.O32Reader.attach({ isStaticMirror: true });
    }
  });
})();
