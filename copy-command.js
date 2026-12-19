if (navigator.clipboard?.writeText) {
  for (const button of document.querySelectorAll("button[data-copy]")) {
    const command = document.getElementById(button.dataset.copy);
    const status = button.parentElement.querySelector('[role="status"]');

    button.hidden = false;
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(command.textContent.trim());
        status.textContent = "Copied";
      } catch {
        status.textContent = "Select the command to copy it.";
        command.closest("pre").focus();
      }
    });
  }
}
