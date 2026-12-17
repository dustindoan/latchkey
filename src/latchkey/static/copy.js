// The Copy buttons. Without this script they stay hidden and the text can still be selected.
for (const button of document.querySelectorAll("[data-copy]")) {
	button.hidden = false;
	button.addEventListener("click", async () => {
		const value = document.getElementById(button.dataset.copy);
		try {
			await navigator.clipboard.writeText(value.textContent);
			button.textContent = "Copied";
		} catch {
			getSelection().selectAllChildren(value);
			button.textContent = "Selected";
		}
		setTimeout(() => { button.textContent = "Copy"; }, 2000);
	});
}
