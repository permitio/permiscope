// Accessible tabs for any [data-tabs] root: click, arrow keys, Home, or End select, and only the active panel is shown.
for (const root of document.querySelectorAll<HTMLElement>('[data-tabs]')) {
	const tabs = [...root.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
	const select = (tab: HTMLButtonElement) => {
		for (const t of tabs) {
			const on = t === tab;
			t.setAttribute('aria-selected', String(on));
			t.tabIndex = on ? 0 : -1;
			const panel = document.getElementById(t.getAttribute('aria-controls') ?? '');
			if (panel) panel.hidden = !on;
		}
	};
	tabs.forEach((tab, i) => {
		tab.addEventListener('click', () => select(tab));
		tab.addEventListener('keydown', (e) => {
			const target: Record<string, number> = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 };
			if (!(e.key in target)) return;
			e.preventDefault();
			const next = tabs[(target[e.key] + tabs.length) % tabs.length];
			select(next);
			next.focus();
		});
	});
}
