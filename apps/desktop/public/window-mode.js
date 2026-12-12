// Runs from <head> before the first paint. The controlled-side card window is transparent
// around its card; marked only after the app boots, it first shows the page background as a
// light rectangle. A plain script file, because the CSP allows no inline scripts.
if (new URLSearchParams(window.location.search).get('windowMode') === 'banner') {
  document.documentElement.classList.add('cc-window');
}
