document.addEventListener("DOMContentLoaded", () => {
    const navToggle = document.getElementById("navToggle");
    const sidebar = document.getElementById("sidebar");

    if (navToggle && sidebar) {
        navToggle.addEventListener("click", () => {
            const isOpen = sidebar.classList.toggle("sidebar-open");
            navToggle.setAttribute("aria-expanded", String(isOpen));
        });
    }

    document.querySelectorAll(".toggle-row").forEach((row) => {
        row.addEventListener("click", () => {
            const targetId = row.getAttribute("data-target");
            const target = document.getElementById(targetId);
            if (target) {
                target.classList.toggle("hidden");
            }
        });
    });
});
