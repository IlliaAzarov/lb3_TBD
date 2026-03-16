const http = require('http');

const APIUrl = 'http://localhost:3000/api';

async function req(path, method = 'GET', body = null, headers = {}) {
    return new Promise((resolve, reject) => {
        const url = new URL(APIUrl + path);
        const options = {
            hostname: url.hostname,
            port: url.port,
            path: url.pathname + url.search,
            method: method,
            headers: {
                'Content-Type': 'application/json',
                ...headers
            }
        };

        const req = http.request(options, (res) => {
            let data = '';
            res.on('data', (chunk) => { data += chunk; });
            res.on('end', () => {
                let parsed;
                try {
                    parsed = JSON.parse(data);
                } catch(e) {
                    parsed = data;
                }
                resolve({ status: res.statusCode, data: parsed });
            });
        });

        req.on('error', (e) => reject(e));
        if (body) req.write(JSON.stringify(body));
        req.end();
    });
}

async function testIP() {
    console.log("=== IP TEST START ===");
    
    // Ensure mode is DAC
    await req('/access-mode', 'PUT', { mode: 'dac' });

    // Setup user
    let res = await req('/users');
    let users = res.data;
    if (!users.find(u => u.user === 'TestIPUser')) {
        users.push({ user: 'TestIPUser', pass: 'simples', mode: 'simple', clearance: 0, fileRights: 1, canDownload: false });
        await req('/users', 'POST', users);
        await req('/users/add-to-acl', 'POST', { username: 'TestIPUser' });
    }
    
    // Create a generic test file in backend
    await req('/files', 'POST', { name: 'ip_test_file.txt', content: 'hello', type: 'txt', level: 0, currentPath: '' });

    // 1. Give pure view access and set IP constraint to "192.168.1.*"
    let aclRes = await req('/acl');
    let acl = aclRes.data;
    if(!acl['TestIPUser']) acl['TestIPUser'] = {};
    acl['TestIPUser']['ip_test_file.txt'] = { view: true, edit: false, save: false, execute: false, ipPattern: '192.168.1.*' };
    await req('/acl', 'PUT', acl);
    
    // 2. Perform a check representing typical localhost connection (127.0.0.1 or ::1 or ::ffff:127.0.0.1)
    let r1 = await req('/acl/check', 'POST', { user: 'TestIPUser', resource: 'ip_test_file.txt', action: 'view' });
    console.log("[Test] DAC IP '192.168.1.*' constraint blocking localhost:", r1.data.allowed === false ? "PASS" : "FAIL", "(Reason:", r1.data.reason, ")");

    // 3. Change IP constraint to match localhost IPv4
    acl['TestIPUser']['ip_test_file.txt'].ipPattern = '127.0.0.1';
    await req('/acl', 'PUT', acl);
    let r2 = await req('/acl/check', 'POST', { user: 'TestIPUser', resource: 'ip_test_file.txt', action: 'view' });
    console.log("[Test] DAC IP '127.0.0.1' constraint allowing localhost IPv4:", r2.data.allowed === true ? "PASS" : "FAIL (" + JSON.stringify(r2.data) + ")");

    // 4. Change IP constraint to match localhost loopback shortcut / IPv6
    acl['TestIPUser']['ip_test_file.txt'].ipPattern = '::1';
    await req('/acl', 'PUT', acl);
    let r3 = await req('/acl/check', 'POST', { user: 'TestIPUser', resource: 'ip_test_file.txt', action: 'view' });
    console.log("[Test] DAC IP '::1' constraint allowing localhost IPv6:", r3.data.allowed === true ? "PASS" : "FAIL (" + JSON.stringify(r3.data) + ")");

    // 5. Test asterisk pattern on localhost
    acl['TestIPUser']['ip_test_file.txt'].ipPattern = '127.0.0.*';
    await req('/acl', 'PUT', acl);
    let r4 = await req('/acl/check', 'POST', { user: 'TestIPUser', resource: 'ip_test_file.txt', action: 'view' });
    console.log("[Test] DAC IP '127.0.0.*' allowing localhost IPv4:", r4.data.allowed === true ? "PASS" : "FAIL (" + JSON.stringify(r4.data) + ")");

    console.log("=== IP TEST END ===");
}

testIP().catch(console.error);
