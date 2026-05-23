// Secure Base Class Module Controller for Presentation Layer UI
class DashboardController {
    constructor() {
        this.authToken = localStorage.getItem('jwt_secure_token');
        this.userRole = localStorage.getItem('user_role_context');
        if (!this.authToken) {
            window.location.href = "/login.html";
        }
    }

    async secureFetch(endpoint, options = {}) {
        // Automatically injects dynamic authentication header vectors into out-of-band network streams
        const defaultHeaders = {
            'Authorization': `Bearer ${this.authToken}`,
            'Content-Type': 'application/json'
        };
        options.headers = { ...defaultHeaders, ...options.headers };
        
        try {
            const response = await fetch(endpoint, options);
            if (response.status === 401 || response.status === 403) {
                alert("Security Threat Alert: Verification structural eviction forced.");
                localStorage.clear();
                window.location.href = "/login.html";
                return null;
            }
            return await response.json();
        } catch (error) {
            console.error("Networking interface structural layer fault: ", error);
        }
    }

    // Contextual XSS mitigation rendering algorithm string wrapper
    sanitizeHTMLOutput(rawString) {
        const parsingNode = document.createElement('div');
        parsingNode.innerText = rawString;
        return parsingNode.innerHTML;
    }

    renderCustomerGrid(targetElementId, customerDataPayload) {
        const anchorNode = document.getElementById(targetElementId);
        if (!anchorNode) return;

        let tableTemplateBuffer = `
            <table class="min-w-full divide-y divide-gray-200 border-2">
                <thead class="bg-gray-50">
                    <tr>
                        <th class="px-6 py-3 text-left text-xs font-medium uppercase tracking-wider">ID</th>
                        <th class="px-6 py-3 text-left text-xs font-medium uppercase tracking-wider">Name</th>
                        <th class="px-6 py-3 text-left text-xs font-medium uppercase tracking-wider">Secure Email Mapping</th>
                    </tr>
                </thead>
                <tbody class="bg-white divide-y divide-gray-200">
        `;

        customerDataPayload.forEach(customer => {
            tableTemplateBuffer += `
                <tr>
                    <td class="px-6 py-4 whitespace-nowrap">${this.sanitizeHTMLOutput(customer.id)}</td>
                    <td class="px-6 py-4 whitespace-nowrap">${this.sanitizeHTMLOutput(customer.first_name)} ${this.sanitizeHTMLOutput(customer.last_name)}</td>
                    <td class="px-6 py-4 whitespace-nowrap"><span class="bg-green-100 text-green-800 text-xs px-2 py-1 rounded font-mono">${this.sanitizeHTMLOutput(customer.email)}</span></td>
                </tr>
            `;
        });

        tableTemplateBuffer += `</tbody></table>`;
        anchorNode.innerHTML = tableTemplateBuffer;
    }
}