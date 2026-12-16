// Follows a demo run: polls the status endpoint and updates the stage list. Reads only; it never starts anything.
(function () {
  "use strict";
  var root = document.getElementById("demo");
  if (!root) return;
  var url = root.getAttribute("data-status");
  var list = document.getElementById("demo-stages");
  var statusLine = document.getElementById("demo-status");
  var runButtons = [document.getElementById("demo-run-full"), document.getElementById("demo-run-all"), document.getElementById("demo-run"), document.getElementById("demo-run-commands")];
  var incidentLine = document.getElementById("demo-incident");
  var labels = { pending: "Waiting", active: "In progress", done: "Done", failed: "Needs a look", skipped: "Skipped" };
  var snap = null, offset = 0, timer = null;

  function clock(seconds) {
    var s = Math.max(0, Math.round(seconds));
    return Math.floor(s / 60) + ":" + ("0" + (s % 60)).slice(-2);
  }

  function status() {
    if (!snap) return "";
    var now = Date.now() / 1000 + offset;
    if (snap.state === "waiting" && snap.start_at) return "Waiting for a safe point in the slot: " + clock(snap.start_at - now) + " left.";
    if (snap.state === "running") return snap.mode === "commands" ? "Running the commands now." : (snap.mode === "full" ? "Starting the lab and running the attacks." : (snap.mode === "all" ? "All six attacks in progress." : "Caldera attack in progress."));
    if (snap.state === "error") return "The run failed: " + snap.message;
    if (snap.state === "sent" && snap.incident) return "Done. The incident is open.";
    if (snap.state === "sent" && snap.next_check) return "Commands sent. The next alert check is in about " + clock(snap.next_check - now) + ".";
    return snap.message || "";
  }

  function render() {
    if (!snap) return;
    snap.stages.forEach(function (st) {
      var li = list.querySelector('[data-key="' + st.key + '"]');
      if (!li) return;
      li.className = "ds-" + st.state;
      li.querySelector(".ds-detail").textContent = st.detail || "";
      li.querySelector(".ds-state").textContent = labels[st.state] || "";
    });
    statusLine.textContent = status();
    runButtons.forEach(function (b) { if (b) b.disabled = !snap.can_run || ((b.id === "demo-run" || b.id === "demo-run-all") && !snap.caldera) || (b.id === "demo-run-full" && !snap.lab); });
    var all = document.getElementById("demo-all"), allList = document.getElementById("demo-all-list");
    if (all && snap.incidents && snap.incidents.length) {
      all.hidden = false;
      document.getElementById("demo-all-count").textContent = snap.incidents.length + " incidents so far (about " + snap.expected + " expected)";
      allList.textContent = "";
      snap.incidents.forEach(function (inc) {
        var li = document.createElement("li"), a = document.createElement("a");
        a.href = "/incidents/" + encodeURIComponent(inc.id);
        a.textContent = "#" + inc.id;
        li.appendChild(a);
        li.appendChild(document.createTextNode(" " + inc.rule));
        allList.appendChild(li);
      });
    }
    if (snap.incident) {
      incidentLine.hidden = false;
      var link = incidentLine.querySelector("a");
      if (!link) { link = document.createElement("a"); incidentLine.appendChild(link); }
      link.href = "/incidents/" + encodeURIComponent(snap.incident.id);
      link.textContent = "Open incident #" + snap.incident.id;
    }
  }

  function poll() {
    fetch(url, { credentials: "same-origin", cache: "no-store" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) {
        if (data) { snap = data; offset = data.now - Date.now() / 1000; render(); }
        var busy = snap && (snap.state === "waiting" || snap.state === "running" || (snap.state === "sent" && !snap.incident) || snap.following);
        timer = setTimeout(poll, busy ? 2000 : 10000);
      })
      .catch(function () { timer = setTimeout(poll, 10000); });
  }

  setInterval(function () { if (snap) statusLine.textContent = status(); }, 1000);
  poll();
})();
