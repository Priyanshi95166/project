// Cloud Security Management Dashboard JavaScript

// Real-time updates
class DashboardManager {
    constructor() {
        this.updateInterval = 30000; // 30 seconds
        this.init();
    }

    init() {
        this.loadAlerts();
        this.startRealTimeUpdates();
        this.bindEvents();
    }

    async loadAlerts() {
        try {
            const response = await fetch('/api/alerts');
            const data = await response.json();

            const alertsContainer = document.getElementById('alerts-container');
            if (alertsContainer) {
                alertsContainer.innerHTML = '';
                data.alerts.forEach(alert => {
                    const alertElement = this.createAlertElement(alert);
                    alertsContainer.appendChild(alertElement);
                });
            }
        } catch (error) {
            console.error('Error loading alerts:', error);
        }
    }

    createAlertElement(alert) {
        const div = document.createElement('div');
        div.className = `p-4 rounded-lg border-l-4 mb-4 severity-${alert.severity}`;
        div.innerHTML = `
            <div class="flex items-center justify-between">
                <div>
                    <h4 class="font-medium">${alert.title}</h4>
                    <p class="text-sm text-gray-400 mt-1">${alert.message}</p>
                    <p class="text-xs text-gray-500 mt-2">${alert.created_at}</p>
                </div>
                <button class="text-gray-400 hover:text-white" onclick="this.parentElement.parentElement.remove()">
                    <i class="fas fa-times"></i>
                </button>
            </div>
        `;
        return div;
    }

    startRealTimeUpdates() {
        setInterval(() => {
            this.loadAlerts();
        }, this.updateInterval);
    }

    bindEvents() {
        // Search functionality
        const searchInput = document.querySelector('input[placeholder="Search..."]');
        if (searchInput) {
            searchInput.addEventListener('input', this.debounce(this.handleSearch.bind(this), 300));
        }

        // Notification dropdown
        const notificationBtn = document.querySelector('button.relative');
        if (notificationBtn) {
            notificationBtn.addEventListener('click', this.toggleNotifications.bind(this));
        }
    }

    handleSearch(event) {
        const query = event.target.value.toLowerCase();
        // Implement search logic here
        console.log('Searching for:', query);
    }

    toggleNotifications() {
        // Implement notification dropdown toggle
        console.log('Toggle notifications');
    }

    debounce(func, wait) {
        let timeout;
        return function executedFunction(...args) {
            const later = () => {
                clearTimeout(timeout);
                func(...args);
            };
            clearTimeout(timeout);
            timeout = setTimeout(later, wait);
        };
    }
}

// Threat monitoring functionality
class ThreatMonitor {
    constructor() {
        this.threats = [];
        this.init();
    }

    init() {
        this.loadThreats();
        this.startMonitoring();
    }

    async loadThreats() {
        try {
            const response = await fetch('/api/threats');
            const data = await response.json();
            this.threats = data.threats;
            this.renderThreats();
        } catch (error) {
            console.error('Error loading threats:', error);
        }
    }

    renderThreats() {
        const container = document.getElementById('threats-container');
        if (!container) return;

        container.innerHTML = '';
        this.threats.forEach(threat => {
            const threatElement = this.createThreatElement(threat);
            container.appendChild(threatElement);
        });
    }

    createThreatElement(threat) {
        const div = document.createElement('div');
        div.className = 'card-bg rounded-lg p-4 mb-4';
        div.innerHTML = `
            <div class="flex items-center justify-between mb-2">
                <h4 class="font-medium">${threat.threat_name}</h4>
                <span class="px-2 py-1 rounded text-xs severity-${threat.risk_level}">${threat.risk_level}</span>
            </div>
            <p class="text-sm text-gray-400 mb-2">${threat.description}</p>
            <div class="flex justify-between text-xs text-gray-500">
                <span>Type: ${threat.threat_type}</span>
                <span>${threat.detected_time}</span>
            </div>
        `;
        return div;
    }

    startMonitoring() {
        setInterval(() => {
            this.loadThreats();
        }, 60000); // Update every minute
    }
}

// Log viewer functionality
class LogViewer {
    constructor() {
        this.currentPage = 1;
        this.perPage = 20;
        this.init();
    }

    init() {
        this.loadLogs();
        this.bindPagination();
    }

    async loadLogs(page = 1) {
        try {
            const response = await fetch(`/api/logs?page=${page}&per_page=${this.perPage}`);
            const data = await response.json();
            this.renderLogs(data.logs);
            this.renderPagination(data);
        } catch (error) {
            console.error('Error loading logs:', error);
        }
    }

    renderLogs(logs) {
        const container = document.getElementById('logs-container');
        if (!container) return;

        container.innerHTML = '';
        logs.forEach(log => {
            const logElement = this.createLogElement(log);
            container.appendChild(logElement);
        });
    }

    createLogElement(log) {
        const tr = document.createElement('tr');
        tr.className = 'border-b border-gray-700 hover:bg-gray-800';
        tr.innerHTML = `
            <td class="py-3 px-4">${log.event_type}</td>
            <td class="py-3 px-4">
                <span class="px-2 py-1 rounded text-xs severity-${log.severity}">${log.severity}</span>
            </td>
            <td class="py-3 px-4 text-gray-400">${log.description}</td>
            <td class="py-3 px-4 text-gray-400">${log.timestamp}</td>
            <td class="py-3 px-4 text-gray-400">${log.source_ip || 'N/A'}</td>
        `;
        return tr;
    }

    renderPagination(data) {
        const pagination = document.getElementById('logs-pagination');
        if (!pagination) return;

        pagination.innerHTML = '';
        for (let i = 1; i <= data.pages; i++) {
            const button = document.createElement('button');
            button.className = `px-3 py-1 mx-1 rounded ${i === data.current_page ? 'bg-blue-600' : 'bg-gray-700 hover:bg-gray-600'}`;
            button.textContent = i;
            button.addEventListener('click', () => this.loadLogs(i));
            pagination.appendChild(button);
        }
    }

    bindPagination() {
        // Additional pagination binding if needed
    }
}

// Initialize components when DOM is loaded
document.addEventListener('DOMContentLoaded', function() {
    // Initialize dashboard manager
    const dashboard = new DashboardManager();

    // Initialize threat monitor
    const threatMonitor = new ThreatMonitor();

    // Initialize log viewer
    const logViewer = new LogViewer();

    // Add loading states
    const addLoadingState = (element) => {
        if (element) {
            element.classList.add('opacity-50', 'pointer-events-none');
            element.innerHTML = '<i class="fas fa-spinner fa-spin mr-2"></i>Loading...';
        }
    };

    const removeLoadingState = (element, originalContent) => {
        if (element) {
            element.classList.remove('opacity-50', 'pointer-events-none');
            element.innerHTML = originalContent;
        }
    };

    // Add smooth scrolling for navigation
    document.querySelectorAll('a[href^="#"]').forEach(anchor => {
        anchor.addEventListener('click', function (e) {
            e.preventDefault();
            const target = document.querySelector(this.getAttribute('href'));
            if (target) {
                target.scrollIntoView({
                    behavior: 'smooth',
                    block: 'start'
                });
            }
        });
    });

    // Add responsive sidebar toggle
    const sidebar = document.querySelector('.sidebar-bg');
    const toggleBtn = document.createElement('button');
    toggleBtn.className = 'fixed top-4 left-4 z-20 lg:hidden bg-blue-600 p-2 rounded-lg';
    toggleBtn.innerHTML = '<i class="fas fa-bars"></i>';
    document.body.appendChild(toggleBtn);

    toggleBtn.addEventListener('click', () => {
        sidebar.classList.toggle('-translate-x-full');
    });

    // Close sidebar when clicking outside on mobile
    document.addEventListener('click', (e) => {
        if (window.innerWidth < 1024 && !sidebar.contains(e.target) && e.target !== toggleBtn) {
            sidebar.classList.add('-translate-x-full');
        }
    });
});

// Utility functions
function formatDate(dateString) {
    const date = new Date(dateString);
    return date.toLocaleString();
}

function getSeverityColor(severity) {
    const colors = {
        'low': 'text-green-400',
        'medium': 'text-yellow-400',
        'high': 'text-orange-400',
        'critical': 'text-red-400'
    };
    return colors[severity] || 'text-gray-400';
}

function showNotification(message, type = 'info') {
    // Create notification element
    const notification = document.createElement('div');
    notification.className = `fixed top-4 right-4 p-4 rounded-lg z-50 ${type === 'error' ? 'bg-red-600' : 'bg-blue-600'}`;
    notification.innerHTML = `
        <div class="flex items-center">
            <i class="fas ${type === 'error' ? 'fa-exclamation-triangle' : 'fa-info-circle'} mr-2"></i>
            <span>${message}</span>
            <button class="ml-4 text-white hover:text-gray-300" onclick="this.parentElement.parentElement.remove()">
                <i class="fas fa-times"></i>
            </button>
        </div>
    `;

    document.body.appendChild(notification);

    // Auto remove after 5 seconds
    setTimeout(() => {
        if (notification.parentElement) {
            notification.remove();
        }
    }, 5000);
}