/* Small progressive enhancements. Everything still works without JS. */
document.documentElement.classList.remove("no-js");
document.documentElement.classList.add("js");

const toggle = document.querySelector(".nav-toggle");
const nav = document.querySelector("#site-nav");
if (toggle && nav) {
  toggle.addEventListener("click", () => {
    const open = nav.classList.toggle("is-open");
    toggle.setAttribute("aria-expanded", String(open));
  });
}

// Submit cart quantity immediately when changed
document.querySelectorAll(".js-qty-form select").forEach((sel) => {
  const btn = sel.form.querySelector(".js-qty-button");
  if (btn) btn.hidden = true;
  sel.addEventListener("change", () => sel.form.submit());
});

// On narrow screens, collapse the filter sidebar at first
const filters = document.querySelector(".filters");
if (filters && window.innerWidth <= 820) {
  filters.open = false;
}
