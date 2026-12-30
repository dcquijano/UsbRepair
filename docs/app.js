(() => {
  const FALLBACK_VERSION = "1.4.2";
  const RELEASE_API = "https://api.github.com/repos/dcquijano/UsbRepair/releases/latest";

  // 1. Theme toggle persisted to localStorage
  const root = document.documentElement;
  const savedTheme = localStorage.getItem("usbrepair-theme");
  if (savedTheme === "light" || savedTheme === "dark") {
    root.setAttribute("data-theme", savedTheme);
  }

  const themeToggle = document.getElementById("theme-toggle");
  if (themeToggle) {
    themeToggle.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      root.setAttribute("data-theme", next);
      localStorage.setItem("usbrepair-theme", next);
    });
  }

  // 2. Mobile menu toggle
  const menuToggle = document.getElementById("mobile-menu-toggle");
  const nav = document.getElementById("primary-nav");
  if (menuToggle && nav) {
    menuToggle.addEventListener("click", () => {
      const open = nav.classList.toggle("open");
      menuToggle.setAttribute("aria-expanded", String(open));
    });
    nav.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => {
        nav.classList.remove("open");
        menuToggle.setAttribute("aria-expanded", "false");
      });
    });
  }

  // 3. Interactive application preview tabs
  const tabs = document.querySelectorAll(".preview-tab");
  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const target = tab.getAttribute("data-tab");
      tabs.forEach((t) => {
        const active = t === tab;
        t.classList.toggle("active", active);
        t.setAttribute("aria-selected", String(active));
      });
      const panelAv = document.getElementById("panel-antivirus");
      const panelMain = document.getElementById("panel-main");
      if (panelAv && panelMain) {
        panelAv.classList.toggle("hidden", target !== "antivirus");
        panelMain.classList.toggle("hidden", target !== "main");
      }
    });
  });

  // 4. Copy-to-clipboard button for SHA-256 verification command
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-copy-target");
      const el = id ? document.getElementById(id) : null;
      if (!el) return;
      const original = btn.textContent;
      try {
        await navigator.clipboard.writeText(el.textContent.trim());
        btn.textContent = "Copied!";
      } catch {
        const range = document.createRange();
        range.selectNodeContents(el);
        const sel = window.getSelection();
        if (sel) {
          sel.removeAllRanges();
          sel.addRange(range);
        }
        btn.textContent = "Selected";
      }
      setTimeout(() => {
        btn.textContent = original;
      }, 1800);
    });
  });

  // 5. Hydrate live latest release links & file sizes from GitHub Releases API (graceful fallback)
  const formatMb = (bytes) => {
    if (!Number.isFinite(bytes) || bytes <= 0) return "";
    return `(${(bytes / (1024 * 1024)).toFixed(1)} MB)`;
  };

  fetch(RELEASE_API, { headers: { Accept: "application/vnd.github+json" } })
    .then((res) => (res.ok ? res.json() : null))
    .then((release) => {
      if (!release || !release.tag_name || !Array.isArray(release.assets)) return;

      const tag = String(release.tag_name);
      const version = tag.replace(/^v/, "");
      const msiAsset = release.assets.find((a) => typeof a.name === "string" && a.name.toLowerCase().endsWith(".msi"));
      const exeAsset = release.assets.find((a) => typeof a.name === "string" && a.name.toLowerCase() === "usbrepair.exe");
      const sumsAsset = release.assets.find((a) => typeof a.name === "string" && a.name.toUpperCase() === "SHA256SUMS.TXT");

      const status = document.getElementById("release-status");
      if (status) status.textContent = `Latest: ${tag}`;

      document.querySelectorAll("[data-release-version-badge]").forEach((el) => {
        el.textContent = tag;
      });

      const headline = document.querySelector("[data-release-headline-badge]");
      if (headline && version !== FALLBACK_VERSION) {
        headline.textContent = `Latest Release: ${tag} · Built-In USB Antivirus`;
      }

      if (msiAsset && msiAsset.browser_download_url) {
        document.querySelectorAll("[data-download-msi]").forEach((a) => {
          a.setAttribute("href", msiAsset.browser_download_url);
        });
        const msiName = document.querySelector("[data-msi-filename]");
        if (msiName) msiName.textContent = msiAsset.name;
        const msiSize = document.querySelector("[data-msi-size]");
        if (msiSize) msiSize.textContent = formatMb(msiAsset.size);
        const verifyCmd = document.getElementById("verify-cmd");
        if (verifyCmd) {
          verifyCmd.textContent = `Get-FileHash .\\${msiAsset.name} -Algorithm SHA256`;
        }
      }

      if (exeAsset && exeAsset.browser_download_url) {
        document.querySelectorAll("[data-download-exe]").forEach((a) => {
          a.setAttribute("href", exeAsset.browser_download_url);
        });
        const exeSize = document.querySelector("[data-exe-size]");
        if (exeSize) exeSize.textContent = formatMb(exeAsset.size);
      }

      if (sumsAsset && sumsAsset.browser_download_url) {
        document.querySelectorAll("[data-download-sums]").forEach((a) => {
          a.setAttribute("href", sumsAsset.browser_download_url);
        });
      }
    })
    .catch(() => {
      // Offline or GitHub API rate limit — static v1.4.2 links remain active.
    });
})();
