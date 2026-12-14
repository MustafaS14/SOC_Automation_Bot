/* Small visual touches: a live UTC clock, a soft spotlight that follows the pointer over cards, numbers that count up,
   and a legend that lights up its planet. Decoration only: nothing here reads or sends data, and every value is put in
   with textContent. The page is complete without it, and with reduced motion on nothing moves. */
(function () {
  "use strict";
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // The clock in the top bar.
  var clock = document.getElementById("clock");
  if (clock) {
    var two = function (n) { return (n < 10 ? "0" : "") + n; };
    var tick = function () {
      var d = new Date();
      clock.textContent = two(d.getUTCHours()) + ":" + two(d.getUTCMinutes()) + ":" + two(d.getUTCSeconds()) + " UTC";
    };
    tick();
    window.setInterval(tick, 1000);
  }

  // A spotlight that follows the pointer over cards: only two custom properties change, and the CSS draws the glow.
  var glow = null;
  document.addEventListener("pointermove", function (e) {
    var el = e.target && e.target.closest ? e.target.closest(".panel, .stat, .hero") : null;
    if (!el || reduce) { return; }
    if (glow) { window.cancelAnimationFrame(glow); }
    glow = window.requestAnimationFrame(function () {
      var r = el.getBoundingClientRect();
      el.style.setProperty("--mx", (e.clientX - r.left) + "px");
      el.style.setProperty("--my", (e.clientY - r.top) + "px");
    });
  }, { passive: true });

  // Numbers count up from zero. The real value is already in the page; this only animates it and ends on it.
  if (!reduce) {
    var counters = document.querySelectorAll("[data-count]");
    Array.prototype.forEach.call(counters, function (el) {
      var end = parseInt(el.getAttribute("data-count"), 10);
      if (!isFinite(end) || end < 1) { return; }
      var begin = null, span = 750;
      el.textContent = "0";
      var step = function (now) {
        if (begin === null) { begin = now; }
        var p = Math.min((now - begin) / span, 1);
        el.textContent = String(Math.round(end * (1 - Math.pow(1 - p, 3))));
        if (p < 1) { window.requestAnimationFrame(step); } else { el.textContent = String(end); }
      };
      window.requestAnimationFrame(step);
    });
  }

  // Pointing at a severity in the dashboard legend lights up that moon on the planet.
  var hero = document.querySelector(".hero");
  if (hero) {
    var items = hero.querySelectorAll(".legend .item[data-sev]");
    Array.prototype.forEach.call(items, function (item) {
      var on = function () { hero.setAttribute("data-hl", item.getAttribute("data-sev")); };
      var off = function () { hero.removeAttribute("data-hl"); };
      item.addEventListener("mouseenter", on);
      item.addEventListener("mouseleave", off);
      item.addEventListener("focusin", on);
      item.addEventListener("focusout", off);
    });
  }

  // The assistant's head turns a little towards the pointer (its mood comes from the server).
  var fab = document.getElementById("chat-open");
  if (fab) {
      if (!reduce) {
      var turn = null;
      document.addEventListener("pointermove", function (e) {
        if (turn) { window.cancelAnimationFrame(turn); }
        turn = window.requestAnimationFrame(function () {
          var r = fab.getBoundingClientRect();
          var dx = (e.clientX - (r.left + r.width / 2)) / Math.max(window.innerWidth / 2, 1);
          var dy = (e.clientY - (r.top + r.height / 2)) / Math.max(window.innerHeight / 2, 1);
          fab.style.setProperty("--ry", String(Math.max(-1, Math.min(1, dx))));
          fab.style.setProperty("--rx", String(Math.max(-1, Math.min(1, dy))));
        });
      }, { passive: true });
    }
  }

  // The assistant has things to say: each time its speech bubble comes round it picks a new line for the current mood.
  var tip = document.getElementById("chat-tip");
  if (fab && tip) {
    var lines = [];
    try { lines = JSON.parse(fab.getAttribute("data-lines") || "[]"); } catch (e) { lines = []; }
    var at = 0;
    tip.addEventListener("animationiteration", function () {
      if (!lines.length) { return; }
      at = (at + 1) % lines.length;
      tip.textContent = lines[at];
    });
  }
  // A click makes it hop before the chat opens.
  if (fab && !reduce) {
    fab.addEventListener("click", function () {
      fab.classList.add("hop");
      window.setTimeout(function () { fab.classList.remove("hop"); }, 520);
    });
  }
})();
