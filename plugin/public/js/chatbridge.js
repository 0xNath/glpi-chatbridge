/*
 * glpi-chatbridge — Strict-CSP client interactions for Channel Mapping & Queue UI.
 * Zero inline scripts or event handlers; binds cleanly on DOMContentLoaded.
 */

(function () {
    'use strict';

    function initRoutingFilter() {
        var searchInput = document.getElementById('chatbridge-routing-search');
        var providerSelect = document.getElementById('chatbridge-provider-filter');
        var tableBody = document.getElementById('chatbridge-routing-tbody');
        var emptyState = document.getElementById('chatbridge-routing-empty');

        if (!tableBody) {
            return;
        }

        function applyFilters() {
            var query = searchInput ? searchInput.value.trim().toLowerCase() : '';
            var provider = providerSelect ? providerSelect.value.trim().toLowerCase() : '';
            var rows = tableBody.querySelectorAll('tr[data-chatbridge-row="1"]');
            var visibleCount = 0;

            rows.forEach(function (row) {
                var rowProvider = (row.getAttribute('data-provider') || '').toLowerCase();
                var rowText = (row.textContent || '').toLowerCase();
                var matchesProvider = provider === '' || rowProvider === provider;
                var matchesQuery = query === '' || rowText.indexOf(query) !== -1;

                if (matchesProvider && matchesQuery) {
                    row.classList.remove('chatbridge-row-hidden');
                    visibleCount += 1;
                } else {
                    row.classList.add('chatbridge-row-hidden');
                }
            });

            if (emptyState) {
                if (visibleCount === 0) {
                    emptyState.classList.remove('chatbridge-row-hidden');
                } else {
                    emptyState.classList.add('chatbridge-row-hidden');
                }
            }
        }

        if (searchInput) {
            searchInput.addEventListener('input', applyFilters);
        }
        if (providerSelect) {
            providerSelect.addEventListener('change', applyFilters);
        }
    }

    function initConfirmForms() {
        var forms = document.querySelectorAll('form[data-chatbridge-confirm]');
        forms.forEach(function (form) {
            form.addEventListener('submit', function (event) {
                var message = form.getAttribute('data-chatbridge-confirm');
                if (message && !window.confirm(message)) {
                    event.preventDefault();
                }
            });
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        initRoutingFilter();
        initConfirmForms();
    });
})();
