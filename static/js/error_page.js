document.addEventListener('DOMContentLoaded', () => {
  if (window.lucide && lucide.createIcons) lucide.createIcons();
  const backBtn = document.getElementById('errorBackBtn');
  if (backBtn) {
    backBtn.addEventListener('click', () => window.history.back());
  }
});
