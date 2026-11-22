// echoeye web ui — M6 stage a skeleton.
// Stage b grows this into the live dashboard: poll /api/ui/state and
// /api/ui/events every 5s and render nodes / probes / events tables.
// No build step, no external libraries — same philosophy as the daemon.
(function () {
  "use strict";
  var el = document.getElementById("content");
  if (el) {
    el.textContent = "ui skeleton loaded (stage a); session ok";
  }
  var node = document.getElementById("node");
  if (node) {
    node.textContent = document.title;
  }
})();
