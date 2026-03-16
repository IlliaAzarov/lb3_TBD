const http = require('http');

const APIUrl = 'http://localhost:3000/api';

async function req(path, method = 'GET', body = null) {
    return new Promise((resolve, reject) => {
        const url = new URL(APIUrl + path);
        const options = {
            hostname: url.hostname,
            port: url.port,
            path: url.pathname + url.search,
            method: method,
            headers: {
                'Content-Type': 'application/json'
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

async function runTests() {
    console.log("=== API TESTS START ===");

    // 1. Get Mode
    let res = await req('/access-mode');
    console.log("[Test] Get Access Mode:", res.data);

    // 2. Set Mode DAC
    await req('/access-mode', 'PUT', { mode: 'dac' });
    res = await req('/access-mode');
    console.log("[Test] Mode correctly set to DAC?", res.data.mode === 'dac' ? "PASS" : "FAIL");

    // 3. Register Users
    res = await req('/users');
    let users = res.data;
    if (!users.find(u => u.user === 'Test1')) {
        users.push({ user: 'Test1', pass: 'simples', mode: 'simple', clearance: 0, fileRights: 1, canDownload: false });
        await req('/users', 'POST', users);
        await req('/users/add-to-acl', 'POST', { username: 'Test1' });
        console.log("[Test] User 'Test1' created.");
    }
    if (!users.find(u => u.user === 'Test2')) {
        users.push({ user: 'Test2', pass: 'Complex123!', mode: 'complex', clearance: 3, fileRights: 3, canDownload: true });
        await req('/users', 'POST', users);
        await req('/users/add-to-acl', 'POST', { username: 'Test2' });
        console.log("[Test] User 'Test2' created.");
    }

    // 4. Create a test file
    await req('/files', 'POST', { name: 't1.txt', content: 'hello', type: 'txt', level: 0, currentPath: '' });
    await req('/files', 'POST', { name: 'secret_m.txt', content: 'shh', type: 'txt', level: 3, currentPath: '' });
    console.log("[Test] Files 't1.txt' and 'secret_m.txt' created.");

    // 5. DAC checks
    let r1 = await req('/acl/check', 'POST', { user: 'Test1', resource: 't1.txt', action: 'view' });
    console.log("[Test] DAC Test1 view t1.txt (default is denied):", r1.data.allowed === false ? "PASS" : "FAIL");

    let aclRes = await req('/acl');
    let acl = aclRes.data;
    if(!acl['Test1']) acl['Test1'] = {};
    acl['Test1']['t1.txt'] = { view: true, edit: false, save: false, execute: false };
    await req('/acl', 'PUT', acl);
    
    r1 = await req('/acl/check', 'POST', { user: 'Test1', resource: 't1.txt', action: 'view' });
    console.log("[Test] DAC Test1 view t1.txt after granting:", r1.data.allowed === true ? "PASS" : "FAIL");

    // Test time constraint
    acl['Test1']['t1.txt'].timeFrom = '00:00';
    acl['Test1']['t1.txt'].timeTo = '00:01'; // Very small window that surely fails
    await req('/acl', 'PUT', acl);
    r1 = await req('/acl/check', 'POST', { user: 'Test1', resource: 't1.txt', action: 'view' });
    console.log("[Test] DAC Test1 view t1.txt out of time window:", r1.data.allowed === false ? "PASS" : "FAIL (" + JSON.stringify(r1.data) + ")");

    // Test IP constraint
    acl['Test1']['t1.txt'].timeFrom = null;
    acl['Test1']['t1.txt'].timeTo = null;
    acl['Test1']['t1.txt'].ipPattern = '10.0.0.1'; // Wrong IP
    await req('/acl', 'PUT', acl);
    r1 = await req('/acl/check', 'POST', { user: 'Test1', resource: 't1.txt', action: 'view' });
    console.log("[Test] DAC Test1 view t1.txt wrong IP:", r1.data.allowed === false ? "PASS" : "FAIL (" + JSON.stringify(r1.data) + ")");

    // 6. Set MAC mode
    await req('/access-mode', 'PUT', { mode: 'mac' });
    res = await req('/access-mode');
    console.log("[Test] Mode correctly set to MAC?", res.data.mode === 'mac' ? "PASS" : "FAIL");
    
    // Note: MAC checks are on the frontend, the backend returns everything on /api/files!
    // Let's verify this security hole by requesting a file with MAC enabled.
    let filesRes = await req('/files?path=');
    let hasSecret = filesRes.data.some(f => f.name === 'secret_m.txt');
    console.log("[Test] Backend MAC filtering (expected FAIL: backend returns metadata for all files):", !hasSecret ? "PASS" : "FAIL (Files are leaked)");

    // Test direct file read regardless of MAC:
    let fileContentReq = await req('/file-content?path=secret_m.txt');
    console.log("[Test] Backend MAC file read restriction (expected FAIL: backend allows reading without auth):", fileContentReq.status !== 200 ? "PASS" : "FAIL (Content returned without authentication check)");

    console.log("=== API TESTS END ===");
}

runTests().catch(console.error);
