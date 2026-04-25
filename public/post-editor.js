(function () {
  var textarea = document.getElementById("contentText");
  if (!textarea) return;

  var photosInput = document.getElementById("photosInput");
  var urlsTextarea = document.getElementById("imageUrlsText");
  var uploadPreview = document.getElementById("uploadPreview");
  var urlPreview = document.getElementById("urlPreview");
  var widthInput = document.getElementById("imgWidth");
  var heightInput = document.getElementById("imgHeight");

  function cleanSize(value) {
    var raw = String(value || "").trim().toLowerCase();
    if (!raw) return "";
    if (/^\d{1,4}$/.test(raw)) return raw + "px";
    if (/^\d{1,4}(\.\d+)?(px|%)$/.test(raw)) return raw;
    return "";
  }

  function buildTokenForBase(base, mode) {
    var width = cleanSize(widthInput && widthInput.value);
    var height = cleanSize(heightInput && heightInput.value);
    var parts = [mode === "upload" ? "[img-upload:" + base : "[img:" + base];
    if (width) parts.push("w=" + width);
    if (height) parts.push("h=" + height);
    return parts.join("|") + "]";
  }

  function insertAtCursor(value) {
    var start = textarea.selectionStart || 0;
    var end = textarea.selectionEnd || 0;
    var before = textarea.value.slice(0, start);
    var after = textarea.value.slice(end);
    var insert = "\n" + value + "\n";

    textarea.value = before + insert + after;
    var cursor = before.length + insert.length;
    textarea.focus();
    textarea.setSelectionRange(cursor, cursor);
  }

  function createPreviewCard(imageSrc, label, tokenBase, mode) {
    var card = document.createElement("article");
    card.className = "preview-card";

    var img = document.createElement("img");
    img.src = imageSrc;
    img.alt = label;
    img.loading = "lazy";

    var code = document.createElement("code");
    code.textContent = tokenBase;

    var button = document.createElement("button");
    button.type = "button";
    button.className = "insert-token";
    button.textContent = "Insertar en cursor";
    button.addEventListener("click", function () {
      insertAtCursor(buildTokenForBase(tokenBase, mode));
    });

    card.appendChild(img);
    card.appendChild(code);
    card.appendChild(button);
    return card;
  }

  function parseUrls(raw) {
    return String(raw || "")
      .split(/[\n,]/)
      .map(function (item) {
        return item.trim();
      })
      .filter(function (item) {
        return /^https?:\/\//i.test(item);
      });
  }

  function renderUrlPreview() {
    if (!urlPreview || !urlsTextarea) return;
    urlPreview.innerHTML = "";

    var urls = parseUrls(urlsTextarea.value);
    urls.forEach(function (url) {
      urlPreview.appendChild(createPreviewCard(url, "URL", url, "url"));
    });
  }

  function renderUploadPreview() {
    if (!uploadPreview || !photosInput) return;
    uploadPreview.innerHTML = "";

    var files = Array.prototype.slice.call(photosInput.files || []);
    files.forEach(function (file, idx) {
      if (!file.type || file.type.indexOf("image/") !== 0) return;
      var localUrl = URL.createObjectURL(file);
      var tokenIndex = String(idx + 1);
      uploadPreview.appendChild(createPreviewCard(localUrl, file.name || "imagen", tokenIndex, "upload"));
    });
  }

  if (urlsTextarea) {
    urlsTextarea.addEventListener("input", renderUrlPreview);
    renderUrlPreview();
  }

  if (photosInput) {
    photosInput.addEventListener("change", renderUploadPreview);
    renderUploadPreview();
  }

  document.addEventListener("click", function (event) {
    var btn = event.target.closest(".insert-token[data-token-base]");
    if (!btn) return;
    var base = btn.getAttribute("data-token-base");
    if (!base) return;
    insertAtCursor(buildTokenForBase(base, "url"));
  });
})();
