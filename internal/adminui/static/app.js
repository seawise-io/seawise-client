"use strict";
(function () {
  var csrf = "";
  var accessCursor = "";
  var killed = false;
  var view = "";
  var page = "";
  var pairTimer = null;
  var pairState = "";
  var pairInfo = {};
  var tunnel = null;
  var messageTimer = null;
  var pendingDelete = null;
  var selected = {};
  var account = null;
  var version = "";
  var apps = [];
  var review = {};
  var PAGES = ["apps", "activity", "settings"];
  var SVG = "http://www.w3.org/2000/svg";
  function $(id) { return document.getElementById(id); }

  // show switches the view; after a change, focus moves to the new view's
  // heading so keyboard and screen reader users are not left on a hidden element.
  function show(id) {
    var signedIn = id === "dashboard";
    ["setup", "closed", "login", "wizard"].forEach(function (x) { $(x).hidden = x !== id; });
    $("auth").hidden = signedIn;
    $("dashboard").hidden = !signedIn;
    if (!signedIn) closeDialogs();
    if (view && view !== id) heading(id).focus();
    view = id;
  }
  function heading(id) {
    if (id === "dashboard") return $("page-" + (page || "apps")).querySelector("h1");
    if (id === "wizard") return $(id).querySelector("[data-step]:not([hidden]) h2") || $(id);
    return $(id).querySelector("h2");
  }
  function route(focus) {
    var name = (location.hash || "").replace(/^#\/?/, "");
    if (PAGES.indexOf(name) < 0) name = "apps";
    var changed = page !== name;
    page = name;
    PAGES.forEach(function (p) {
      $("page-" + p).hidden = p !== name;
      if (p === name) $("nav-" + p).setAttribute("aria-current", "page"); else $("nav-" + p).removeAttribute("aria-current");
    });
    if (focus && changed && view === "dashboard") heading("dashboard").focus();
  }
  function say(text, kind) {
    var m = $("message");
    clearTimeout(messageTimer);
    m.textContent = text || "";
    m.className = "toast" + (kind ? " " + kind : "");
    // On the password forms the error shows under the field; the live region still announces it.
    ["setup", "login"].forEach(function (f) { $(f + "-error").textContent = ""; });
    if (kind === "error" && (view === "setup" || view === "login")) {
      $(view + "-error").textContent = text;
      m.className = "toast visually-hidden";
    }
    if (text) messageTimer = setTimeout(function () { m.textContent = ""; }, kind ? 10000 : 5000);
  }
  function result(r, ok, failed) {
    if (r.ok) say(ok); else say(r.body.error || failed, "error");
  }
  function call(method, path, body) {
    var headers = { "Accept": "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (method !== "GET" && csrf) headers["X-CSRF-Token"] = csrf;
    return fetch(path, {
      method: method, headers: headers, credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body)
    }).then(function (r) {
      if (r.status === 401 && view === "dashboard" && path !== "/api/auth/status") refresh();
      return r.json().catch(function () { return {}; }).then(function (j) { return { ok: r.ok, status: r.status, body: j }; });
    });
  }
  function el(tag, className, text) {
    var e = document.createElement(tag);
    if (className) e.className = className;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function eye(off) {
    var s = document.createElementNS(SVG, "svg");
    s.setAttribute("width", "18");
    s.setAttribute("height", "18");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("fill", "none");
    s.setAttribute("stroke", "currentColor");
    s.setAttribute("stroke-width", "2");
    s.setAttribute("aria-hidden", "true");
    s.setAttribute("focusable", "false");
    var p = document.createElementNS(SVG, "path");
    p.setAttribute("d", "M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z");
    s.appendChild(p);
    var c = document.createElementNS(SVG, "circle");
    c.setAttribute("cx", "12");
    c.setAttribute("cy", "12");
    c.setAttribute("r", "3");
    s.appendChild(c);
    if (off) {
      var l = document.createElementNS(SVG, "path");
      l.setAttribute("d", "M3 3l18 18");
      s.appendChild(l);
    }
    return s;
  }
  // revealable adds a show/hide button; fields in the same group show and hide together.
  function revealable(inputs) {
    var setters = [];
    function setAll(shown) { setters.forEach(function (f) { f(shown); }); }
    inputs.forEach(function (input) {
      var wrap = el("span", "pw-wrap");
      input.parentNode.insertBefore(wrap, input);
      wrap.appendChild(input);
      var b = el("button", "pw-toggle");
      b.type = "button";
      setters.push(function (shown) {
        input.type = shown ? "text" : "password";
        b.setAttribute("aria-pressed", shown ? "true" : "false");
        b.setAttribute("aria-label", shown ? "Hide password" : "Show password");
        b.textContent = "";
        b.appendChild(eye(shown));
      });
      b.addEventListener("click", function () { setAll(input.type === "password"); input.focus(); });
      wrap.appendChild(b);
      if (input.form) input.form.addEventListener("submit", function () { setAll(false); });
      var dlg = wrap.closest("dialog");
      if (dlg) dlg.addEventListener("close", function () { setAll(false); });
    });
    setAll(false);
  }
  function icon(kind) {
    var s = document.createElementNS(SVG, "svg");
    s.setAttribute("width", "14");
    s.setAttribute("height", "14");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("aria-hidden", "true");
    s.setAttribute("focusable", "false");
    if (kind === "play") {
      s.setAttribute("fill", "currentColor");
      var p = document.createElementNS(SVG, "polygon");
      p.setAttribute("points", "6 4 20 12 6 20 6 4");
      s.appendChild(p);
    } else {
      s.setAttribute("fill", "none");
      s.setAttribute("stroke", "currentColor");
      s.setAttribute("stroke-width", "2");
      [6, 14].forEach(function (x) {
        var r = document.createElementNS(SVG, "rect");
        r.setAttribute("x", String(x)); r.setAttribute("y", "4"); r.setAttribute("width", "4"); r.setAttribute("height", "16");
        s.appendChild(r);
      });
    }
    return s;
  }
  function closeDialogs() {
    ["pair-dialog", "delete-dialog", "disconnect-dialog", "password-dialog", "add-dialog"].forEach(function (id) { if ($(id).open) $(id).close(); });
  }
  function agentName() {
    return (account && account.server_name) || pairInfo.server_name || $("pair-name").value.trim() || "This Agent";
  }

  // Apps: one row per app, with what the review list says about it.
  function act(localID, action, ok) {
    return call("POST", "/api/targets/review", { local_id: localID, action: action }).then(function (r) {
      result(r, ok || "Saved.", "Failed.");
      loadApps();
    });
  }
  // keepFocus puts the keyboard focus back on the same control after the
  // list is rebuilt, or on another control of the same app, or on the page heading.
  function keepFocus(ul, keep, fallback) {
    if (!keep) return;
    var controls = Array.prototype.slice.call(ul.querySelectorAll("button, input"));
    var same = controls.filter(function (b) { return b.dataset.localId === keep.id; });
    var exact = same.filter(function (b) { return b.dataset.action === keep.action; });
    (exact[0] || same[0] || $(fallback)).focus();
  }
  function focused(ul) {
    var active = document.activeElement;
    return active && ul.contains(active) ? { id: active.dataset.localId, action: active.dataset.action } : null;
  }
  var REASONS = {
    "public address": "a public address",
    "mail port": "a mail port", "network gateway": "your network gateway"
  };
  function joinPlain(list) {
    if (list.length < 2) return list.join("");
    return list.slice(0, -1).join(", ") + " and " + list[list.length - 1];
  }
  function reasonText(reasons) {
    return "Points at " + joinPlain(reasons.map(function (r) { return REASONS[r] || "the " + r; })) + ".";
  }
  function appStatus(a) {
    if (a.status === "disabled") return ["pill-off", "Disabled"];
    if (killed) return ["pill-warn pill-paused", "Paused"];
    if (pairState !== "paired" || (tunnel && (tunnel.hold_text || !tunnel.up))) return ["pill-muted", "Offline"];
    if (a.status === "over-limit") return ["pill-warn", "Over limit"];
    if (a.status === "not-synced") return ["pill-warn", "Not synced"];
    if (!a.subdomain) return ["pill-muted", "Syncing"];
    return ["pill-ok", "Online"];
  }
  function svgIcon(paths) {
    var NS = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(NS, "svg");
    svg.setAttribute("width", "16"); svg.setAttribute("height", "16"); svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none"); svg.setAttribute("stroke", "currentColor"); svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round"); svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true"); svg.setAttribute("focusable", "false");
    paths.forEach(function (d) { var e = document.createElementNS(NS, "path"); e.setAttribute("d", d); svg.appendChild(e); });
    return svg;
  }
  var ICON_OPEN = ["M15 3h6v6", "M10 14 21 3", "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"];
  var ICON_TRASH = ["M3 6h18", "M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2", "M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"];
  function askDelete(a, name, from) {
    pendingDelete = { ids: [a.local_id], name: name, from: from };
    $("delete-title").textContent = "Delete “" + name + "”?";
    $("delete-message").textContent = "This will stop exposing this app through Seawise.io.";
    $("delete-dialog").showModal();
    $("delete-cancel").focus();
  }
  function confirmDelete() {
    var d = pendingDelete;
    pendingDelete = null;
    $("delete-dialog").close();
    if (!d) return;
    d.from.focus();
    if (d.ids.length === 1) {
      call("POST", "/api/apps/delete", { local_id: d.ids[0] }).then(function (r) {
        result(r, "Removed " + d.name + ".", "Failed to delete app.");
        loadApps();
      });
      return;
    }
    bulk(d.ids, function (id) { return call("POST", "/api/apps/delete", { local_id: id }); }, "Removed", "deleted");
  }
  var SORT_KEY = "seawise-agent-sort";
  var sort = { by: "", desc: false };
  try { var saved = JSON.parse(localStorage.getItem(SORT_KEY) || "{}"); if (saved.by) sort = { by: String(saved.by), desc: !!saved.desc }; } catch (e) { /* no saved order */ }
  var STATUS_ORDER = ["Online", "Syncing", "Over limit", "Not synced", "Paused", "Offline", "Disabled"];
  function sortValue(a, by) {
    if (by === "name") return (a.name || a.host + ":" + a.port).toLowerCase();
    if (by === "status") { var i = STATUS_ORDER.indexOf(appStatus(a)[1]); return i < 0 ? STATUS_ORDER.length : i; }
    return a.status === "disabled" ? 1 : 0;
  }
  function sorted(list) {
    if (!sort.by) return list;
    return list.slice().sort(function (x, y) {
      var a = sortValue(x, sort.by), b = sortValue(y, sort.by);
      var c = typeof a === "string" ? a.localeCompare(b) : a - b;
      if (c === 0) c = sortValue(x, "name").localeCompare(sortValue(y, "name"));
      return sort.desc ? -c : c;
    });
  }
  function renderSort() {
    Array.prototype.forEach.call(document.querySelectorAll(".app-head .sort"), function (b) {
      var on = b.dataset.sort === sort.by;
      b.classList.toggle("is-asc", on && !sort.desc);
      b.classList.toggle("is-desc", on && sort.desc);
      b.setAttribute("aria-label", "Sort by " + b.textContent.toLowerCase() + (on ? (sort.desc ? ", sorted descending" : ", sorted ascending") : ""));
    });
  }
  // bulk runs one request per app, one after another, then reports once.
  var bulkBusy = false;
  function setBulkBusy(on) {
    bulkBusy = on;
    ["bulk-on", "bulk-off", "bulk-delete", "bulk-clear"].forEach(function (id) { $(id).disabled = on; });
  }
  function bulk(ids, send, done, verb) {
    if (bulkBusy || !ids.length) return;
    setBulkBusy(true);
    var failed = 0;
    ids.reduce(function (p, id) {
      return p.then(function () { return send(id).then(function (r) { if (r.ok) delete selected[id]; else failed++; }); });
    }, Promise.resolve()).then(function () {
      var n = ids.length - failed;
      if (failed) say(failed + " of " + ids.length + " apps could not be " + verb + ".", "error");
      else say(done + " " + n + (n === 1 ? " app." : " apps."));
      setBulkBusy(false);
      loadApps();
    });
  }
  function selectedIds() {
    return apps.map(function (a) { return a.local_id; }).filter(function (id) { return selected[id]; });
  }
  function renderBulk() {
    var ids = selectedIds();
    var all = $("select-all");
    all.checked = ids.length > 0 && ids.length === apps.length;
    all.indeterminate = ids.length > 0 && ids.length < apps.length;
    all.disabled = apps.length === 0;
    $("bulk-bar").hidden = ids.length === 0;
    $("bulk-count").textContent = ids.length + " selected";
  }
  function renderAppFilter() {
    var sel = $("access-app");
    var sig = apps.map(function (a) { return a.local_id + "=" + a.name; }).join("|");
    if (sel.dataset.sig === sig) return;
    sel.dataset.sig = sig;
    var keep = sel.value;
    while (sel.options.length > 1) sel.remove(1);
    apps.slice().sort(function (x, y) { return sortValue(x, "name").localeCompare(sortValue(y, "name")); }).forEach(function (a) {
      var o = el("option", "", a.name || a.host + ":" + a.port);
      o.value = a.local_id;
      sel.appendChild(o);
    });
    sel.value = keep;
    if (sel.value !== keep) sel.value = "";
  }
  function renderApps() {
    var ul = $("apps");
    var keep = focused(ul);
    ul.textContent = "";
    var on = apps.filter(function (a) { return a.status !== "disabled"; }).length;
    $("nav-apps-count").textContent = apps.length ? String(apps.length) : "";
    var sub = "";
    if (apps.length) sub = killed ? "all paused" : pairState !== "paired" ? "not reachable until connected" : on + " of " + apps.length + " enabled";
    $("apps-count").textContent = sub;
    $("apps-empty").hidden = apps.length > 0;
    var live = {};
    apps.forEach(function (a) { if (selected[a.local_id]) live[a.local_id] = true; });
    selected = live;
    renderSort();
    renderAppFilter();
    renderBulk();
    sorted(apps).forEach(function (a) {
      var where = a.host + ":" + a.port;
      var name = a.name || "App at " + where;
      var rv = review[a.local_id] || {};
      var off = a.status === "disabled";
      var li = el("li", "app-row" + (off ? " is-off" : ""));
      var ic = el("span", "app-icon" + (off ? " is-off" : ""), (a.name || "?").charAt(0).toUpperCase());
      ic.setAttribute("aria-hidden", "true");
      var lead = el("span", "app-lead");
      var cb = el("input", "check");
      cb.type = "checkbox";
      cb.checked = !!selected[a.local_id];
      cb.setAttribute("aria-label", "Select " + name);
      cb.dataset.localId = a.local_id;
      cb.dataset.action = "select";
      cb.addEventListener("change", function () {
        if (cb.checked) selected[a.local_id] = true; else delete selected[a.local_id];
        li.classList.toggle("is-selected", cb.checked);
        renderBulk();
      });
      if (cb.checked) li.className += " is-selected";
      lead.appendChild(cb);
      lead.appendChild(ic);
      li.appendChild(lead);
      var main = el("div", "app-main");
      main.appendChild(el("span", "app-name", name));
      main.appendChild(el("span", "app-addr", where));
      var reasons = (rv.reasons || []).filter(function (r) { return r !== "this machine"; });
      var note = a.account_off ? "Turned off on Seawise.io. Turn it on there to use it again."
        : a.removed_from_account ? "Removed from your Seawise.io account. Turn it on to add it back."
        : a.sync_error && !off ? a.sync_error
        : rv.refused ? "Connections refused: " + rv.refused : reasons.length && !off ? reasonText(reasons) : "";
      if (note) {
        main.appendChild(el("span", "app-note" + (rv.refused || (a.sync_error && !off) ? " bad" : ""), note));
        li.className += " is-warn";
      }
      li.appendChild(main);
      var st = appStatus(a);
      var pill = el("span", "pill " + st[0]);
      var dot = el("span", "pill-dot");
      dot.setAttribute("aria-hidden", "true");
      pill.appendChild(dot);
      pill.appendChild(document.createTextNode(st[1]));
      li.appendChild(pill);
      var swWrap = el("span", "app-switch");
      var sw = el("button", "switch");
      sw.type = "button";
      sw.setAttribute("role", "switch");
      sw.setAttribute("aria-checked", off ? "false" : "true");
      sw.setAttribute("aria-label", "Enable " + name);
      sw.dataset.localId = a.local_id;
      sw.dataset.action = "toggle";
      sw.addEventListener("click", function () {
        if (sw.dataset.busy) return;
        sw.dataset.busy = "1";
        act(a.local_id, off ? "enable" : "disable", off ? "Turned on " + name + "." : "Turned off " + name + ".");
      });
      swWrap.appendChild(sw);
      li.appendChild(swWrap);
      var end = el("div", "app-end");
      if (st[1] === "Online" && /^https:\/\//.test(a.url || "")) {
        var open = el("a", "icon-btn");
        open.href = a.url;
        open.target = "_blank";
        open.rel = "noopener noreferrer";
        open.title = a.url.replace(/^https:\/\//, "");
        open.setAttribute("aria-label", "Open " + name + " at " + open.title);
        open.appendChild(svgIcon(ICON_OPEN));
        end.appendChild(open);
      }
      var del = el("button", "icon-btn icon-danger");
      del.type = "button";
      del.title = "Delete";
      del.setAttribute("aria-label", "Delete " + name);
      del.dataset.localId = a.local_id;
      del.dataset.action = "delete";
      del.appendChild(svgIcon(ICON_TRASH));
      del.addEventListener("click", function () { askDelete(a, name, del); });
      end.appendChild(del);
      li.appendChild(end);
      ul.appendChild(li);
    });
    keepFocus(ul, keep, "apps-heading");
  }
  function loadApps() {
    return Promise.all([call("GET", "/api/apps"), call("GET", "/api/targets/review")]).then(function (rs) {
      if (rs[0].ok) apps = rs[0].body.apps || [];
      review = {};
      if (rs[1].ok) (rs[1].body.items || []).forEach(function (it) { review[it.local_id] = it; });
      renderApps();
    });
  }

  function find(s, key, test) {
    if (!s || typeof s !== "object") return null;
    var v = key(s);
    if (test(v)) return v;
    return find(s.status, key, test);
  }
  function renderStatus(status) {
    var holds = find(status, function (s) { return s.agent && s.agent.Holds; }, Array.isArray) || [];
    killed = holds.indexOf("kill_switch") >= 0;
    tunnel = find(status, function (s) { return s.agent && s.agent.Tunnel; }, function (v) { return v && typeof v === "object"; });
    var b = status && typeof status === "object" ? (status.version ? status : status.status || {}) : {};
    account = b.account && typeof b.account === "object" ? b.account : null;
    version = typeof b.version === "string" ? b.version : "";
    var label = version ? "Seawise.io Agent " + (/^\d/.test(version) ? "v" : "") + version : "";
    $("version-footer").textContent = label;
    $("auth-version").textContent = label || "Seawise.io Agent";
    $("agent-id").textContent = account && account.server_id ? account.server_id : "";
    $("agent-id-row").hidden = !(account && account.server_id);
    renderUpdate(status, label);
    renderClock(status);
    var ks = $("kill-switch");
    ks.textContent = "";
    ks.appendChild(icon(killed ? "play" : "pause"));
    ks.appendChild(document.createTextNode(killed ? "Resume all" : "Pause all"));
    ks.className = "btn " + (killed ? "btn-primary" : "btn-danger-outline");
    $("paused-note").hidden = !killed;
    renderTop();
    renderKill();
    renderApps();
  }
  function renderUpdate(status, label) {
    var u = find(status, function (s) { return s.updates; }, function (v) { return v && typeof v === "object"; }) || {};
    var text = "";
    if (u.available && u.available.version) {
      text = "Version " + u.available.version + " is available. This Agent does not update itself: recreate its container with the new image.";
    } else if (u.state === "expired") {
      text = "Update information could not be verified because it has expired. Your apps are not affected.";
    }
    var box = $("update");
    box.textContent = text;
    if (text && u.available && u.available.ref) {
      var more = el("details", "banner-more");
      more.appendChild(el("summary", "", "Show image"));
      more.appendChild(el("code", "", u.available.ref));
      box.appendChild(more);
    }
    box.hidden = !text;
    var sv = $("settings-version");
    sv.textContent = "";
    sv.appendChild(el("span", "", label || "Unknown version"));
    var badge = null;
    if (u.available && u.available.version) {
      badge = el("span", "pill pill-warn ver-badge");
      badge.appendChild(svgIcon(["M12 19V5", "M5 12l7-7 7 7"]));
      badge.appendChild(document.createTextNode("Update available: " + u.available.version));
    } else if (u.state === "ok") {
      badge = el("span", "pill pill-ok ver-badge");
      badge.appendChild(svgIcon(["M20 6 9 17l-5-5"]));
      badge.appendChild(document.createTextNode("Up to date"));
    } else if (u.state === "pending") {
      badge = el("span", "pill pill-muted ver-badge", "Checking for updates");
    } else if (u.state === "expired" || u.state === "error") {
      badge = el("span", "pill pill-warn ver-badge", "Could not check for updates");
    } else if (u.state === "not_configured" || u.state === "disabled") {
      badge = el("span", "pill pill-muted ver-badge", "Update checks are off");
    }
    if (badge) sv.appendChild(badge);
  }
  function renderClock(status) {
    var c = find(status, function (s) { return s.clock; }, function (v) { return v && typeof v === "object"; }) || {};
    var text = c.state === "wrong" ? (c.text || "The clock on this computer is wrong.") : "";
    $("clock").textContent = text;
    $("clock").hidden = !text;
  }

  // renderTop sums up pairing and connection state in the top bar.
  function renderKill() {
    $("kill-switch").hidden = !killed && pairState !== "paired";
  }
  function renderTop() {
    var kind = "pill-warn";
    var text = "Not connected";
    var meta = $("pair-state");
    var s = pairInfo;
    meta.textContent = "";
    if (pairState === "paired") {
      if (killed) { kind = "pill-warn pill-paused"; text = "Paused"; }
      else if (tunnel && tunnel.hold_text) { text = "On hold"; }
      else if (tunnel && !tunnel.up) { kind = "pill-warn pill-busy"; text = "Reconnecting"; }
      else { kind = "pill-ok"; text = "Connected"; }
      if (!killed && tunnel && tunnel.hold_text) meta.textContent = "On hold: " + tunnel.hold_text + ". Nothing on this computer was changed.";
      else if (account && account.user_email) {
        meta.appendChild(document.createTextNode("connected to "));
        meta.appendChild(el("strong", "", account.user_email));
      }
    } else if (pairState === "pending") {
      kind = "pill-warn pill-busy"; text = "Waiting for approval";
      meta.textContent = s.error || "Approve the code on Seawise.io.";
    } else if (pairState === "reconnect") {
      text = "Needs reconnecting";
      meta.textContent = "Connect again to bring this Agent back.";
    } else if (s.error) {
      meta.textContent = s.error;
    }
    $("status-badge").className = "pill pill-top " + kind;
    $("status-text").textContent = text;
    $("topbar").className = "topbar" + (pairState === "paired" ? "" : " warn");
    $("agent-name").textContent = agentName();
    $("settings-name").textContent = agentName();
    $("disconnect-title").textContent = "Disconnect " + ((account && account.server_name) || pairInfo.server_name || "this Agent") + "?";
  }

  function fmtBytes(n) {
    n = Number(n) || 0;
    var units = ["B", "KB", "MB", "GB", "TB"];
    var i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i === 0 || n >= 10 ? Math.round(n) : Math.round(n * 10) / 10) + " " + units[i];
  }
  function fmtDuration(ms) {
    ms = Number(ms) || 0;
    if (ms < 1000) return ms + " ms";
    var s = Math.round(ms / 1000);
    if (s < 60) return s + "s";
    var m = Math.floor(s / 60);
    if (m < 60) return m + "m " + String(s % 60).padStart(2, "0") + "s";
    return Math.floor(m / 60) + "h " + String(m % 60).padStart(2, "0") + "m";
  }
  function fmtTime(t) {
    var d = new Date(t);
    if (isNaN(d.getTime())) return String(t || "");
    var time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
    if (d.toDateString() === new Date().toDateString()) return time;
    return d.toLocaleDateString([], { month: "short", day: "numeric" }) + " " + time;
  }
  var RESULTS = {
    ok: ["result-ok", "OK"], refused: ["result-bad", "Refused"], denied: ["result-bad", "Denied"],
    unreachable: ["result-warn", "No reply"], busy: ["result-warn", "Busy"], malformed: ["result-bad", "Malformed"]
  };
  function cell(tr, text, className) {
    var td = el("td", className, text);
    tr.appendChild(td);
    return td;
  }
  var accessSeq = 0;
  function loadAccess(cursor) {
    var seq = ++accessSeq;
    var q = "?limit=50" + (cursor ? "&cursor=" + encodeURIComponent(cursor) : "");
    var filtered = false;
    [["q", "access-q"], ["app", "access-app"], ["result", "access-result"], ["period", "access-period"]].forEach(function (f) {
      var v = $(f[1]).value.trim();
      if (v) { q += "&" + f[0] + "=" + encodeURIComponent(v); filtered = true; }
    });
    $("access-clear").hidden = !filtered;
    call("GET", "/api/access-log" + q).then(function (r) {
      if (seq !== accessSeq) return;
      var tbody = $("access-rows");
      tbody.textContent = "";
      var empty = $("access-empty");
      if (!r.ok) { empty.textContent = "Activity is not available right now."; empty.hidden = false; return; }
      var entries = r.body.entries || [];
      var more = !!r.body.next;
      empty.textContent = more ? "No matching visits here. Use Older to look further back."
        : cursor ? "No older visits." : filtered ? "No visits match these filters." : "No visits yet.";
      empty.hidden = entries.length > 0;
      entries.forEach(function (e) {
        var tr = document.createElement("tr");
        cell(tr, fmtTime(e.time), "t-time");
        var app = cell(tr, e.name || e.app, "t-app");
        if (e.target) app.appendChild(el("span", "t-target", e.target));
        cell(tr, e.peer, "t-mono");
        cell(tr, fmtBytes(e.bytes_out));
        cell(tr, fmtBytes(e.bytes_in));
        cell(tr, fmtDuration(e.duration_ms));
        var res = RESULTS[e.result] || ["result-warn", e.result];
        cell(tr, "").appendChild(el("span", "result " + res[0], res[1]));
        tbody.appendChild(tr);
      });
      accessCursor = r.body.next || "";
      var older = $("access-older");
      if (!accessCursor && document.activeElement === older) $("access-newest").focus();
      older.disabled = !accessCursor;
    });
  }

  // The first-run wizard lives for this browser tab only; reloading lands on the main screen.
  var WIZ = "seawise-agent-wizard";
  var wizShown = "";
  function wizStep() { try { return sessionStorage.getItem(WIZ) || ""; } catch (e) { return ""; } }
  function setWiz(step) {
    try { if (step) sessionStorage.setItem(WIZ, step); else sessionStorage.removeItem(WIZ); } catch (e) { /* storage off: no wizard */ }
    if (!step) { show("dashboard"); return; }
    renderWizard();
  }
  function renderWizard() {
    var step = wizStep();
    if ((step === "name" || step === "connect") && pairState === "paired") step = "app";
    if (step !== wizStep()) { try { sessionStorage.setItem(WIZ, step); } catch (e) { /* ignore */ } }
    ["name", "connect", "app"].forEach(function (k) { $("wiz-" + k).hidden = k !== step; });
    if (step === "connect") {
      var s = pairInfo || {};
      $("wiz-code").textContent = s.code || "";
      var url = typeof s.approve_url === "string" && /^https?:\/\//.test(s.approve_url) ? s.approve_url : "";
      $("wiz-link").hidden = !url;
      $("wiz-link").href = url || "#";
      $("wiz-connect-error").textContent = s.state !== "pending" && s.error ? s.error : "";
    }
    show("wizard");
    if (wizShown !== step) {
      wizShown = step;
      var input = $("wiz-" + step).querySelector("input");
      (input || heading("wizard")).focus();
    }
  }
  function renderPair(s) {
    s = s || {};
    var paired = s.state === "paired";
    var pending = s.state === "pending";
    var reconnect = s.state === "reconnect";
    var open = $("pair-open");
    open.hidden = paired;
    open.textContent = pending ? "Show code" : reconnect ? "Reconnect" : "Connect to account";
    $("disconnect-open").hidden = !(paired || reconnect);
    var acct = $("account-open");
    acct.hidden = !(paired && /^https?:\/\//.test(s.account_url || ""));
    if (!acct.hidden) acct.href = s.account_url;
    $("pair-dialog-title").textContent = pending ? "Approve on Seawise.io" : "Connect to your Seawise.io account";
    $("pair-form").hidden = paired || pending;
    $("pair-error").textContent = !paired && !pending && s.error ? s.error : "";
    $("pair-pending").hidden = !pending;
    if (pending) {
      $("pair-code").textContent = s.code || "";
      var link = $("pair-link");
      var url = typeof s.approve_url === "string" && /^https?:\/\//.test(s.approve_url) ? s.approve_url : "";
      link.hidden = !url;
      link.href = url || "#";
      $("pair-key").textContent = s.key_fingerprint ? "Device key, for support: " + s.key_fingerprint : "";
    }
    if (!pending && !paired && s.server_name && !$("pair-name").value) $("pair-name").value = s.server_name;
    if (pending && !pairTimer) pairTimer = setInterval(loadPair, 3000);
    if (!pending && pairTimer) { clearInterval(pairTimer); pairTimer = null; }
    var was = pairState;
    pairState = s.state || "";
    pairInfo = s;
    if (wizStep()) { renderWizard(); if (was === "pending" && paired) refresh(); return; }
    renderTop();
    renderKill();
    renderApps();
    if (was === "pending" && !pending && $("pair-dialog").open) {
      $("pair-dialog").close();
      open.hidden ? heading("dashboard").focus() : open.focus();
    }
    if (was === "pending" && paired) { say("Connected to Seawise.io."); refresh(); }
  }
  function loadPair() {
    return call("GET", "/api/pair/status").then(function (r) {
      if (r.ok) renderPair(r.body);
      else renderPair({ state: "unavailable", error: r.body.error || "Pairing status is unavailable." });
    });
  }
  function loadStatus() {
    return call("GET", "/api/status").then(function (r) {
      $("status").textContent = JSON.stringify(r.body, null, 2);
      renderStatus(r.body);
    });
  }
  function refresh() {
    call("GET", "/api/auth/status").then(function (r) {
      var s = r.body || {};
      csrf = s.csrf || "";
      if (s.setup_required) { show(s.setup_timed_out ? "closed" : "setup"); return; }
      if (!s.authenticated) { show("login"); return; }
      if (!wizStep()) show("dashboard");
      loadStatus();
      loadPair();
      loadApps();
      loadAccess("");
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    [["setup-password", "setup-confirm"], ["login-password"], ["password-current"], ["password-new", "password-confirm"]].forEach(function (g) { revealable(g.map($)); });
    route(false);
    window.addEventListener("hashchange", function () { route(true); });
    $("select-all").addEventListener("change", function () {
      var on = $("select-all").checked;
      selected = {};
      if (on) apps.forEach(function (a) { selected[a.local_id] = true; });
      renderApps();
    });
    $("bulk-clear").addEventListener("click", function () { selected = {}; renderApps(); $("select-all").focus(); });
    $("bulk-on").addEventListener("click", function () {
      bulk(selectedIds(), function (id) { return call("POST", "/api/targets/review", { local_id: id, action: "enable" }); }, "Turned on", "turned on");
    });
    $("bulk-off").addEventListener("click", function () {
      bulk(selectedIds(), function (id) { return call("POST", "/api/targets/review", { local_id: id, action: "disable" }); }, "Turned off", "turned off");
    });
    $("bulk-delete").addEventListener("click", function () {
      var ids = selectedIds();
      if (!ids.length || bulkBusy) return;
      var one = ids.length === 1 && apps.filter(function (a) { return a.local_id === ids[0]; })[0];
      pendingDelete = { ids: ids, name: one ? one.name || one.host + ":" + one.port : ids.length + " apps", from: $("apps-heading") };
      $("delete-title").textContent = ids.length === 1 ? "Delete 1 app?" : "Delete " + ids.length + " apps?";
      $("delete-message").textContent = "This will stop exposing these apps through Seawise.io.";
      $("delete-dialog").showModal();
      $("delete-cancel").focus();
    });
    Array.prototype.forEach.call(document.querySelectorAll(".app-head .sort"), function (b) {
      b.addEventListener("click", function () {
        sort = { by: b.dataset.sort, desc: sort.by === b.dataset.sort ? !sort.desc : false };
        try { localStorage.setItem(SORT_KEY, JSON.stringify(sort)); } catch (e) { /* storage off */ }
        renderApps();
      });
    });
    function poll() {
      if (view !== "dashboard" || document.hidden || document.querySelector("dialog[open]")) return;
      loadStatus();
      loadPair();
      if (page === "apps") loadApps();
    }
    setInterval(poll, 5000);
    // Polls pause in background tabs; catch up as soon as the tab is back.
    document.addEventListener("visibilitychange", poll);
    window.addEventListener("focus", poll);
    $("setup").addEventListener("submit", function (e) {
      e.preventDefault();
      // The server limit is in bytes; accented letters and symbols take 2 to 4.
      var bytes = new TextEncoder().encode($("setup-password").value).length;
      if (bytes < 10) { say("Use at least 10 characters.", "error"); return; }
      if (bytes > 72) { say("That password is too long. Use up to 72 characters; accented letters and symbols count as 2 to 4.", "error"); return; }
      if ($("setup-password").value !== $("setup-confirm").value) { say("The two passwords do not match.", "error"); return; }
      call("POST", "/api/setup", { password: $("setup-password").value }).then(function (r) {
        if (!r.ok) { result(r, "", "Setup failed."); return; }
        say("");
        $("setup").reset();
        try { sessionStorage.setItem(WIZ, "name"); } catch (e) { /* storage off: no wizard */ }
        refresh();
      });
    });
    $("login").addEventListener("submit", function (e) {
      e.preventDefault();
      call("POST", "/api/auth/login", { password: $("login-password").value }).then(function (r) {
        if (r.ok) say(""); else say(r.body.error || "Sign-in failed.", "error");
        $("login-password").value = "";
        refresh();
      });
    });

    $("wiz-name").addEventListener("submit", function (e) {
      e.preventDefault();
      var name = $("wiz-agent-name").value.trim();
      if (!name) { $("wiz-name-error").textContent = "Please enter a name."; return; }
      $("wiz-name-error").textContent = "";
      $("pair-name").value = name;
      call("POST", "/api/pair/start", { server_name: name }).then(function (r) {
        if (!r.ok) { $("wiz-name-error").textContent = r.body.error || "Could not start connecting."; return; }
        try { sessionStorage.setItem(WIZ, "connect"); } catch (err) { /* ignore */ }
        renderPair(r.body);
      });
    });
    $("wiz-connect-skip").addEventListener("click", function () {
      call("POST", "/api/pair/cancel").then(function (r) {
        if (r.ok) pairInfo = r.body;
        setWiz("app");
        loadPair();
      });
    });
    $("wiz-app").addEventListener("submit", function (e) {
      e.preventDefault();
      var name = $("wiz-app-name").value.trim();
      var host = $("wiz-app-host").value.trim();
      var port = parseInt($("wiz-app-port").value, 10);
      var err = $("wiz-app-error");
      if (!name) { err.textContent = "Please enter an app name."; return; }
      if (!host) { err.textContent = "Please enter an address: a container name, host name or IP."; return; }
      if (!port || port < 1 || port > 65535) { err.textContent = "Please enter a port from 1 to 65535."; return; }
      call("POST", "/api/apps/add", { name: name, host: host, port: port }).then(function (r) {
        if (!r.ok) { err.textContent = r.body.error || "Failed to add app."; return; }
        say("App added: " + name + ".");
        setWiz("");
        refresh();
      });
    });
    $("wiz-app-skip").addEventListener("click", function () { setWiz(""); refresh(); });

    $("add-open").addEventListener("click", function () {
      $("add-app").reset();
      $("add-error").textContent = "";
      $("add-dialog").showModal();
      $("app-name").focus();
    });
    $("add-cancel").addEventListener("click", function () { $("add-dialog").close(); });
    $("add-dialog").addEventListener("close", function () { if (view === "dashboard") $("add-open").focus(); });
    $("add-app").addEventListener("submit", function (e) {
      e.preventDefault();
      var name = $("app-name").value.trim();
      var host = $("app-host").value.trim();
      var port = parseInt($("app-port").value, 10);
      var err = $("add-error");
      if (!name) { err.textContent = "Please enter an app name."; return; }
      if (!host) { err.textContent = "Please enter an address: a container name, host name or IP."; return; }
      if (!port || port < 1 || port > 65535) { err.textContent = "Please enter a port from 1 to 65535."; return; }
      call("POST", "/api/apps/add", { name: name, host: host, port: port }).then(function (r) {
        if (!r.ok) { err.textContent = r.body.error || "Failed to add app."; return; }
        $("add-dialog").close();
        say("App added: " + name + ".");
        loadApps();
      });
    });

    $("pair-open").addEventListener("click", function () {
      $("pair-dialog").showModal();
      (pairState === "pending" ? $("pair-code") : $("pair-name")).focus();
    });
    $("pair-close").addEventListener("click", function () { $("pair-dialog").close(); });
    $("pair-dialog").addEventListener("close", function () {
      if (view === "dashboard" && !$("pair-open").hidden) $("pair-open").focus();
    });
    $("pair-form").addEventListener("submit", function (e) {
      e.preventDefault();
      say("");
      call("POST", "/api/pair/start", { server_name: $("pair-name").value }).then(function (r) {
        if (!r.ok) { $("pair-error").textContent = r.body.error || "Could not start connecting."; return; }
        renderPair(r.body);
        $("pair-code").focus();
      });
    });
    $("pair-cancel").addEventListener("click", function () {
      call("POST", "/api/pair/cancel").then(function (r) {
        if (r.ok) renderPair(r.body); else $("pair-error").textContent = r.body.error || "Could not cancel.";
        $("pair-name").focus();
      });
    });

    $("disconnect-open").addEventListener("click", function () {
      $("disconnect-dialog").showModal();
      $("disconnect-cancel").focus();
    });
    $("disconnect-cancel").addEventListener("click", function () { $("disconnect-dialog").close(); });
    $("disconnect-dialog").addEventListener("close", function () {
      if (view === "dashboard" && !$("disconnect-open").hidden) $("disconnect-open").focus();
    });
    $("disconnect-confirm").addEventListener("click", function () {
      $("disconnect-confirm").disabled = true;
      call("POST", "/api/disconnect").then(function (r) {
        $("disconnect-confirm").disabled = false;
        $("disconnect-dialog").close();
        if (!r.ok) say(r.body.error || "Failed to disconnect.", "error");
        else if (r.body.told) say("Disconnected from Seawise.io.");
        else say("Disconnected on this computer, but Seawise.io could not be reached. Remove this Agent on Seawise.io.", "warning");
        refresh();
        loadPair().then(function () { $("pair-open").hidden ? heading("dashboard").focus() : $("pair-open").focus(); });
      });
    });

    $("delete-cancel").addEventListener("click", function () { $("delete-dialog").close(); });
    $("delete-confirm").addEventListener("click", confirmDelete);
    $("delete-dialog").addEventListener("close", function () {
      if (pendingDelete) { pendingDelete.from.focus(); pendingDelete = null; }
    });

    $("kill-switch").addEventListener("click", function () {
      call("POST", "/api/kill-switch", { on: !killed }).then(function (r) {
        if (r.ok) say(r.body.on ? "All apps paused." : "All apps resumed."); else say(r.body.error || "Failed.", "error");
        loadStatus();
      });
    });
    $("access-newest").addEventListener("click", function () { loadAccess(""); });
    var searchTimer = 0;
    ["access-app", "access-result", "access-period"].forEach(function (id) { $(id).addEventListener("change", function () { clearTimeout(searchTimer); loadAccess(""); }); });
    $("access-q").addEventListener("input", function () {
      clearTimeout(searchTimer);
      accessCursor = "";
      $("access-older").disabled = true;
      searchTimer = setTimeout(function () { loadAccess(""); }, 300);
    });
    $("access-clear").addEventListener("click", function () {
      ["access-q", "access-app", "access-result", "access-period"].forEach(function (id) { $(id).value = ""; });
      clearTimeout(searchTimer);
      loadAccess("");
      $("access-q").focus();
    });
    $("access-older").addEventListener("click", function () { if (accessCursor) loadAccess(accessCursor); });

    $("password-open").addEventListener("click", function () {
      $("password-form").reset();
      $("password-error").textContent = "";
      $("password-dialog").showModal();
      $("password-current").focus();
    });
    $("password-cancel").addEventListener("click", function () { $("password-dialog").close(); });
    $("password-dialog").addEventListener("close", function () {
      if (view === "dashboard") $("password-open").focus();
    });
    $("password-form").addEventListener("submit", function (e) {
      e.preventDefault();
      var next = $("password-new").value;
      var bytes = new TextEncoder().encode(next).length;
      if (bytes < 10 || bytes > 72) { $("password-error").textContent = "The new password must be 10 to 72 bytes. Accented letters and symbols count as 2 to 4."; return; }
      if (next !== $("password-confirm").value) { $("password-error").textContent = "The new passwords do not match."; return; }
      call("POST", "/api/auth/password", { current_password: $("password-current").value, password: next }).then(function (r) {
        if (!r.ok) { $("password-error").textContent = r.body.error || "Could not change the password."; return; }
        csrf = r.body.csrf || csrf;
        $("password-dialog").close();
        say("Password changed.");
      });
    });
    $("logout").addEventListener("click", function () {
      call("POST", "/api/auth/logout").then(function () { csrf = ""; refresh(); });
    });
    refresh();
  });
})();
