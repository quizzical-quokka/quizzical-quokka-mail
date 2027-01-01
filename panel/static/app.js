document.addEventListener("click", async (event) => {
  const button = event.target.closest("button");
  if (!button) return;
  if (button.classList.contains("disclosure")) {
    const panel = document.getElementById(button.getAttribute("aria-controls"));
    panel.hidden = !panel.hidden;
    button.setAttribute("aria-expanded", String(!panel.hidden));
  } else if (button.hasAttribute("data-menu")) {
    const open = document.querySelector("aside").classList.toggle("open");
    button.setAttribute("aria-expanded", String(open));
  } else if (button.dataset.open) {
    const dialog = document.getElementById(button.dataset.open);
    if (button.dataset.address) dialog.querySelector("[name=address]").value = button.dataset.address;
    dialog.showModal();
  } else if (button.hasAttribute("data-close")) {
    button.closest("dialog").close();
  } else if (button.hasAttribute("data-dismiss")) {
    button.closest(".notice").remove();
  } else if (button.hasAttribute("data-eye")) {
    const field = button.previousElementSibling;
    field.type = field.type === "text" ? "password" : "text";
    button.setAttribute("aria-label", field.type === "text" ? "Hide password" : "Show password");
  } else if (button.hasAttribute("data-copy")) {
    const code =
      button.previousElementSibling.querySelector(":scope > code") || button.previousElementSibling;
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.classList.add("copied");
      setTimeout(() => button.classList.remove("copied"), 1300);
    } catch {
      window.getSelection().selectAllChildren(code);
    }
  }
});
document.querySelectorAll("dialog").forEach((dialog) => {
  dialog.addEventListener("close", () => {
    dialog.querySelectorAll("input[name=password]").forEach((field) => {
      field.value = "";
    });
  });
});
document.addEventListener("submit", (event) => {
  if (event.submitter) {
    event.submitter.disabled = true;
    event.submitter.setAttribute("aria-busy", "true");
    if (event.target.matches(".recheck"))
      event.submitter.querySelector("span").textContent = "Checking…";
  }
});
window.addEventListener("pageshow", () => {
  document.querySelectorAll("[aria-busy]").forEach((button) => {
    button.disabled = false;
    button.removeAttribute("aria-busy");
    if (button.closest(".recheck")) button.querySelector("span").textContent = "Recheck DNS";
  });
  const target = document.getElementById(location.hash.slice(1));
  if (target && target.matches("button.row")) target.click();
  const current = document.getElementById(new URL(location.href).searchParams.get("domain"));
  if (current?.matches(".report") && current.getBoundingClientRect().top > innerHeight * 0.55) {
    current.scrollIntoView();
  }
});
