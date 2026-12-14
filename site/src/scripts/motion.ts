// Page motion for the landing page. The layout adds the `motion` class to <html> only when the visitor has not
// asked for reduced motion, so everything here is progressive: without it, every element is simply visible.
const root = document.documentElement;

if (root.classList.contains('motion')) {
	// Scroll reveals: an element with [data-reveal] eases in once, the first time it enters the viewport.
	const reveal = new IntersectionObserver(
		(entries) => {
			for (const entry of entries) {
				if (!entry.isIntersecting) continue;
				entry.target.classList.add('in');
				reveal.unobserve(entry.target);
			}
		},
		{ rootMargin: '0px 0px -10% 0px', threshold: 0.1 },
	);
	document.querySelectorAll('[data-reveal]').forEach((el) => reveal.observe(el));

	// The hero scan: a beam sweeps the code, comes back to the cited line, and locks on it.
	const figure = document.querySelector<HTMLElement>('[data-scan]');
	const focus = figure?.querySelector<HTMLElement>('.ln--focus');
	const code = figure?.querySelector<HTMLElement>('.catch__code');
	if (figure && focus && code) {
		const measure = () => {
			const top = focus.getBoundingClientRect().top - code.getBoundingClientRect().top;
			figure.style.setProperty('--focus-y', `${top}px`);
			figure.style.setProperty('--focus-h', `${focus.offsetHeight}px`);
			figure.style.setProperty('--code-h', `${code.offsetHeight}px`);
		};
		measure();
		requestAnimationFrame(() => figure.classList.add('is-scanning'));
		document.fonts?.ready.then(measure);
		addEventListener('resize', measure, { passive: true });
	}
}
