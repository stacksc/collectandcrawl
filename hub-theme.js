/* Light/dark theme. Runs in <head> so the page never flashes the wrong colours. Choice: Auto (follow the device), Light or Dark; kept in this browser only. */
(function () {
  var K = "cc_theme", d = document.documentElement, mq = window.matchMedia ? matchMedia("(prefers-color-scheme: light)") : null;
  function pref() { try { var v = localStorage.getItem(K); return v === "light" || v === "dark" ? v : "auto"; } catch (e) { return "auto"; } }
  function apply() {
    var p = pref(), t = p === "auto" ? (mq && mq.matches ? "light" : "dark") : p;
    d.setAttribute("data-theme", t); d.setAttribute("data-pref", p);
    var m = document.querySelector('meta[name="theme-color"]'); if (m) m.setAttribute("content", t === "light" ? "#f4f5f8" : "#0b0f17");
    var b = document.querySelectorAll(".thm button"); for (var i = 0; i < b.length; i++) b[i].setAttribute("aria-pressed", String(b[i].getAttribute("data-v") === p));
  }
  apply();
  if (mq) { if (mq.addEventListener) mq.addEventListener("change", apply); else if (mq.addListener) mq.addListener(apply); }
  document.addEventListener("DOMContentLoaded", function () {
    var w = document.createElement("div"); w.className = "thm"; w.setAttribute("role", "group"); w.setAttribute("aria-label", "Colour theme");
    [["auto", "Auto"], ["light", "Light"], ["dark", "Dark"]].forEach(function (o) {
      var b = document.createElement("button"); b.type = "button"; b.textContent = o[1]; b.setAttribute("data-v", o[0]);
      b.onclick = function () { try { if (o[0] === "auto") localStorage.removeItem(K); else localStorage.setItem(K, o[0]); } catch (e) {} apply(); };
      w.appendChild(b);
    });
    var top = document.querySelector(".top");
    if (top) top.appendChild(w); else { w.style.cssText = "position:fixed;top:10px;right:10px;z-index:40"; document.body.appendChild(w); }
    apply();
  });
  window.addEventListener("storage", function (e) { if (e.key === K) apply(); });
})();
