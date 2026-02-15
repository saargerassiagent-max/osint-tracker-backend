"""
OSINT Entity Tracker Backend
Simple REST API with SQLite for tracking entities and findings
"""

import sqlite3
import json
import os
from datetime import datetime
from flask import Flask, request, jsonify, g
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

DATABASE = 'osint_tracker.db'

# ============== DATABASE HELPERS ==============

def get_db():
    """Get database connection for current request context"""
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def init_db():
    """Initialize database with required tables"""
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    
    # Entities table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS entities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            type TEXT NOT NULL CHECK(type IN ('person', 'company', 'domain', 'property', 'other')),
            tags TEXT DEFAULT '[]',
            notes TEXT DEFAULT '',
            property_data TEXT DEFAULT '{}',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Findings table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entity_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            content TEXT DEFAULT '',
            source TEXT DEFAULT '',
            url TEXT DEFAULT '',
            tags TEXT DEFAULT '[]',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (entity_id) REFERENCES entities(id) ON DELETE CASCADE
        )
    ''')
    
    # Tags table for quick lookup
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            color TEXT DEFAULT '#6366f1'
        )
    ''')
    
    # Auth table (simple single-user for now)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS auth (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL
        )
    ''')
    
    # Insert default auth if not exists (admin/admin)
    cursor.execute('SELECT COUNT(*) FROM auth')
    if cursor.fetchone()[0] == 0:
        cursor.execute("INSERT INTO auth (id, username, password_hash) VALUES (1, 'admin', 'admin')")
    
    # Tasks table for sub-agent code review
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            parent_agent TEXT NOT NULL,
            sub_agent TEXT DEFAULT '',
            task_type TEXT NOT NULL CHECK(task_type IN ('feature', 'bugfix', 'refactor')),
            description TEXT NOT NULL,
            status TEXT DEFAULT 'pending' CHECK(status IN ('pending', 'in_progress', 'reviewing', 'fixing', 'completed', 'approved')),
            iterations INTEGER DEFAULT 0,
            code_snapshot TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Reviews table for code review comments
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id INTEGER NOT NULL,
            reviewer TEXT NOT NULL,
            status TEXT DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'changes_requested')),
            comments TEXT DEFAULT '[]',
            code_snapshot TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (task_id) REFERENCES tasks(id) ON DELETE CASCADE
        )
    ''')
    
    # Add property_data column if it doesn't exist (for existing databases)
    try:
        cursor.execute('ALTER TABLE entities ADD COLUMN property_data TEXT DEFAULT "{}"')
    except sqlite3.OperationalError:
        pass  # Column already exists
    
    conn.commit()
    conn.close()
    print("✅ Database initialized")

# ============== AUTH MIDDLEWARE ==============

def check_auth():
    """Simple auth check - just verify auth header exists"""
    auth_header = request.headers.get('Authorization')
    return auth_header is not None and auth_header.startswith('Basic ')

# ============== ENTITY ENDPOINTS ==============

@app.route('/api/entities', methods=['GET'])
def get_entities():
    """Get all entities with optional filtering by tags"""
    db = get_db()
    cursor = db.cursor()
    
    tag_filter = request.args.get('tag')
    search = request.args.get('search')
    
    query = 'SELECT * FROM entities'
    params = []
    conditions = []
    
    if tag_filter:
        conditions.append("tags LIKE ?")
        params.append(f'%"{tag_filter}"%')
    
    if search:
        conditions.append("(name LIKE ? OR notes LIKE ?)")
        params.extend([f'%{search}%', f'%{search}%'])
    
    if conditions:
        query += ' WHERE ' + ' AND '.join(conditions)
    
    query += ' ORDER BY updated_at DESC'
    
    cursor.execute(query, params)
    entities = cursor.fetchall()
    
    # Get recent findings count for each entity
    result = []
    for entity in entities:
        cursor.execute(
            'SELECT COUNT(*) FROM findings WHERE entity_id = ?',
            (entity['id'],)
        )
        findings_count = cursor.fetchone()[0]
        
        cursor.execute(
            'SELECT created_at FROM findings WHERE entity_id = ? ORDER BY created_at DESC LIMIT 1',
            (entity['id'],)
        )
        last_finding = cursor.fetchone()
        
        result.append({
            'id': entity['id'],
            'name': entity['name'],
            'type': entity['type'],
            'tags': json.loads(entity['tags']),
            'notes': entity['notes'],
            'property_data': json.loads(entity['property_data']) if entity['property_data'] else {},
            'findings_count': findings_count,
            'last_activity': last_finding['created_at'] if last_finding else entity['updated_at'],
            'created_at': entity['created_at'],
            'updated_at': entity['updated_at']
        })
    
    return jsonify(result)

@app.route('/api/entities/<int:entity_id>', methods=['GET'])
def get_entity(entity_id):
    """Get single entity with all findings"""
    db = get_db()
    cursor = db.cursor()
    
    cursor.execute('SELECT * FROM entities WHERE id = ?', (entity_id,))
    entity = cursor.fetchone()
    
    if not entity:
        return jsonify({'error': 'Entity not found'}), 404
    
    # Get all findings for this entity
    cursor.execute(
        'SELECT * FROM findings WHERE entity_id = ? ORDER BY created_at DESC',
        (entity_id,)
    )
    findings = cursor.fetchall()
    
    return jsonify({
        'id': entity['id'],
        'name': entity['name'],
        'type': entity['type'],
        'tags': json.loads(entity['tags']),
        'notes': entity['notes'],
        'property_data': json.loads(entity['property_data']) if entity['property_data'] else {},
        'findings': [{
            'id': f['id'],
            'title': f['title'],
            'content': f['content'],
            'source': f['source'],
            'url': f['url'],
            'tags': json.loads(f['tags']),
            'created_at': f['created_at']
        } for f in findings],
        'created_at': entity['created_at'],
        'updated_at': entity['updated_at']
    })

@app.route('/api/entities', methods=['POST'])
def create_entity():
    """Create new entity"""
    if not check_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.get_json()
    
    if not data.get('name') or not data.get('type'):
        return jsonify({'error': 'Name and type are required'}), 400
    
    if data['type'] not in ['person', 'company', 'domain', 'property', 'other']:
        return jsonify({'error': 'Invalid type'}), 400
    
    db = get_db()
    cursor = db.cursor()
    
    tags = json.dumps(data.get('tags', []))
    property_data = json.dumps(data.get('property_data', {}))
    
    cursor.execute(
        'INSERT INTO entities (name, type, tags, notes, property_data) VALUES (?, ?, ?, ?, ?)',
        (data['name'], data['type'], tags, data.get('notes', ''), property_data)
    )
    
    entity_id = cursor.lastrowid
    db.commit()
    
    return jsonify({'id': entity_id, 'message': 'Entity created'}), 201

@app.route('/api/entities/<int:entity_id>', methods=['PUT'])
def update_entity(entity_id):
    """Update entity"""
    if not check_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.get_json()
    db = get_db()
    cursor = db.cursor()
    
    # Check if entity exists
    cursor.execute('SELECT id FROM entities WHERE id = ?', (entity_id,))
    if not cursor.fetchone():
        return jsonify({'error': 'Entity not found'}), 404
    
    # Build update query
    updates = []
    params = []
    
    if 'name' in data:
        updates.append('name = ?')
        params.append(data['name'])
    if 'type' in data:
        if data['type'] not in ['person', 'company', 'domain', 'property', 'other']:
            return jsonify({'error': 'Invalid type'}), 400
        updates.append('type = ?')
        params.append(data['type'])
    if 'tags' in data:
        updates.append('tags = ?')
        params.append(json.dumps(data['tags']))
    if 'notes' in data:
        updates.append('notes = ?')
        params.append(data['notes'])
    if 'property_data' in data:
        updates.append('property_data = ?')
        params.append(json.dumps(data['property_data']))
    
    updates.append('updated_at = CURRENT_TIMESTAMP')
    
    params.append(entity_id)
    
    cursor.execute(
        f"UPDATE entities SET {', '.join(updates)} WHERE id = ?",
        params
    )
    db.commit()
    
    return jsonify({'message': 'Entity updated'})

@app.route('/api/entities/<int:entity_id>', methods=['DELETE'])
def delete_entity(entity_id):
    """Delete entity and all its findings"""
    if not check_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    db = get_db()
    cursor = db.cursor()
    
    cursor.execute('DELETE FROM findings WHERE entity_id = ?', (entity_id,))
    cursor.execute('DELETE FROM entities WHERE id = ?', (entity_id,))
    db.commit()
    
    return jsonify({'message': 'Entity deleted'})

# ============== FINDINGS ENDPOINTS ==============

@app.route('/api/entities/<int:entity_id>/findings', methods=['GET'])
def get_findings(entity_id):
    """Get all findings for an entity"""
    db = get_db()
    cursor = db.cursor()
    
    cursor.execute(
        'SELECT * FROM findings WHERE entity_id = ? ORDER BY created_at DESC',
        (entity_id,)
    )
    findings = cursor.fetchall()
    
    return jsonify([{
        'id': f['id'],
        'entity_id': f['entity_id'],
        'title': f['title'],
        'content': f['content'],
        'source': f['source'],
        'url': f['url'],
        'tags': json.loads(f['tags']),
        'created_at': f['created_at']
    } for f in findings])

@app.route('/api/entities/<int:entity_id>/findings', methods=['POST'])
def create_finding(entity_id):
    """Add a finding to an entity"""
    if not check_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.get_json()
    
    if not data.get('title'):
        return jsonify({'error': 'Title is required'}), 400
    
    db = get_db()
    cursor = db.cursor()
    
    # Verify entity exists
    cursor.execute('SELECT id FROM entities WHERE id = ?', (entity_id,))
    if not cursor.fetchone():
        return jsonify({'error': 'Entity not found'}), 404
    
    tags = json.dumps(data.get('tags', []))
    
    cursor.execute(
        'INSERT INTO findings (entity_id, title, content, source, url, tags) VALUES (?, ?, ?, ?, ?, ?)',
        (entity_id, data['title'], data.get('content', ''), data.get('source', ''), data.get('url', ''), tags)
    )
    
    # Update entity's updated_at timestamp
    cursor.execute('UPDATE entities SET updated_at = CURRENT_TIMESTAMP WHERE id = ?', (entity_id,))
    
    finding_id = cursor.lastrowid
    db.commit()
    
    return jsonify({'id': finding_id, 'message': 'Finding added'}), 201

@app.route('/api/findings/<int:finding_id>', methods=['PUT'])
def update_finding(finding_id):
    """Update a finding"""
    if not check_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.get_json()
    db = get_db()
    cursor = db.cursor()
    
    updates = []
    params = []
    
    if 'title' in data:
        updates.append('title = ?')
        params.append(data['title'])
    if 'content' in data:
        updates.append('content = ?')
        params.append(data['content'])
    if 'source' in data:
        updates.append('source = ?')
        params.append(data['source'])
    if 'url' in data:
        updates.append('url = ?')
        params.append(data['url'])
    if 'tags' in data:
        updates.append('tags = ?')
        params.append(json.dumps(data['tags']))
    
    if not updates:
        return jsonify({'error': 'No fields to update'}), 400
    
    params.append(finding_id)
    
    cursor.execute(
        f"UPDATE findings SET {', '.join(updates)} WHERE id = ?",
        params
    )
    db.commit()
    
    return jsonify({'message': 'Finding updated'})

@app.route('/api/findings/<int:finding_id>', methods=['DELETE'])
def delete_finding(finding_id):
    """Delete a finding"""
    if not check_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    db = get_db()
    cursor = db.cursor()
    
    cursor.execute('DELETE FROM findings WHERE id = ?', (finding_id,))
    db.commit()
    
    return jsonify({'message': 'Finding deleted'})

# ============== TAGS ENDPOINTS ==============

@app.route('/api/tags', methods=['GET'])
def get_all_tags():
    """Get all unique tags from entities"""
    db = get_db()
    cursor = db.cursor()
    
    cursor.execute('SELECT tags FROM entities')
    all_tags = set()
    
    for row in cursor.fetchall():
        tags = json.loads(row['tags'])
        all_tags.update(tags)
    
    return jsonify(sorted(list(all_tags)))

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get dashboard statistics"""
    db = get_db()
    cursor = db.cursor()
    
    # Total entities
    cursor.execute('SELECT COUNT(*) FROM entities')
    total_entities = cursor.fetchone()[0]
    
    # Entities by type
    cursor.execute('SELECT type, COUNT(*) as count FROM entities GROUP BY type')
    by_type = {row['type']: row['count'] for row in cursor.fetchall()}
    
    # Total findings
    cursor.execute('SELECT COUNT(*) FROM findings')
    total_findings = cursor.fetchone()[0]
    
    # Recent activity (last 7 days)
    cursor.execute('''
        SELECT COUNT(*) FROM findings 
        WHERE created_at >= datetime('now', '-7 days')
    ''')
    recent_findings = cursor.fetchone()[0]
    
    # Get all unique tags
    cursor.execute('SELECT tags FROM entities')
    all_tags = set()
    for row in cursor.fetchall():
        tags = json.loads(row['tags'])
        all_tags.update(tags)
    
    return jsonify({
        'total_entities': total_entities,
        'entities_by_type': by_type,
        'total_findings': total_findings,
        'recent_findings': recent_findings,
        'total_tags': len(all_tags),
        'tags': sorted(list(all_tags))
    })

# ============== AUTH ENDPOINTS ==============

@app.route('/api/auth/login', methods=['POST'])
def login():
    """Simple login endpoint"""
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    
    db = get_db()
    cursor = db.cursor()
    
    cursor.execute('SELECT * FROM auth WHERE username = ? AND password_hash = ?', (username, password))
    user = cursor.fetchone()
    
    if user:
        return jsonify({'success': True, 'username': username})
    else:
        return jsonify({'error': 'Invalid credentials'}), 401

# ============== TASK ENDPOINTS (Sub-Agent Code Review) ==============

@app.route('/api/tasks', methods=['GET'])
def get_tasks():
    """Get all tasks, optionally filtered by status"""
    db = get_db()
    cursor = db.cursor()
    
    status_filter = request.args.get('status')
    
    query = 'SELECT * FROM tasks'
    params = []
    
    if status_filter:
        query += ' WHERE status = ?'
        params.append(status_filter)
    
    query += ' ORDER BY updated_at DESC'
    
    cursor.execute(query, params)
    tasks = cursor.fetchall()
    
    return jsonify([{
        'id': t['id'],
        'parent_agent': t['parent_agent'],
        'sub_agent': t['sub_agent'],
        'task_type': t['task_type'],
        'description': t['description'],
        'status': t['status'],
        'iterations': t['iterations'],
        'code_snapshot': t['code_snapshot'],
        'created_at': t['created_at'],
        'updated_at': t['updated_at']
    } for t in tasks])

@app.route('/api/tasks/<int:task_id>', methods=['GET'])
def get_task(task_id):
    """Get single task with review history"""
    db = get_db()
    cursor = db.cursor()
    
    cursor.execute('SELECT * FROM tasks WHERE id = ?', (task_id,))
    task = cursor.fetchone()
    
    if not task:
        return jsonify({'error': 'Task not found'}), 404
    
    # Get reviews for this task
    cursor.execute('SELECT * FROM reviews WHERE task_id = ? ORDER BY created_at DESC', (task_id,))
    reviews = cursor.fetchall()
    
    return jsonify({
        'id': task['id'],
        'parent_agent': task['parent_agent'],
        'sub_agent': task['sub_agent'],
        'task_type': task['task_type'],
        'description': task['description'],
        'status': task['status'],
        'iterations': task['iterations'],
        'code_snapshot': task['code_snapshot'],
        'created_at': task['created_at'],
        'updated_at': task['updated_at'],
        'reviews': [{
            'id': r['id'],
            'reviewer': r['reviewer'],
            'status': r['status'],
            'comments': json.loads(r['comments']) if r['comments'] else [],
            'code_snapshot': r['code_snapshot'],
            'created_at': r['created_at']
        } for r in reviews]
    })

@app.route('/api/tasks', methods=['POST'])
def create_task():
    """Create a new task (spawn sub-agent)"""
    data = request.get_json()
    
    if not data.get('parent_agent') or not data.get('description') or not data.get('task_type'):
        return jsonify({'error': 'parent_agent, task_type, and description are required'}), 400
    
    if data['task_type'] not in ['feature', 'bugfix', 'refactor']:
        return jsonify({'error': 'Invalid task_type'}), 400
    
    db = get_db()
    cursor = db.cursor()
    
    # Determine sub_agent based on task_type
    sub_agent_map = {
        'feature': 'frontend_dev',
        'bugfix': 'backend_dev', 
        'refactor': 'devops'
    }
    sub_agent = data.get('sub_agent', sub_agent_map.get(data['task_type'], 'general'))
    
    cursor.execute(
        'INSERT INTO tasks (parent_agent, sub_agent, task_type, description, status, code_snapshot) VALUES (?, ?, ?, ?, ?, ?)',
        (data['parent_agent'], sub_agent, data['task_type'], data['description'], 'in_progress', data.get('code_snapshot', ''))
    )
    
    task_id = cursor.lastrowid
    db.commit()
    
    return jsonify({
        'id': task_id,
        'message': 'Task created, sub-agent assigned',
        'sub_agent': sub_agent
    }), 201

@app.route('/api/tasks/<int:task_id>', methods=['PUT'])
def update_task(task_id):
    """Update task status or details"""
    data = request.get_json()
    db = get_db()
    cursor = db.cursor()
    
    # Check if task exists
    cursor.execute('SELECT * FROM tasks WHERE id = ?', (task_id,))
    task = cursor.fetchone()
    
    if not task:
        return jsonify({'error': 'Task not found'}), 404
    
    # Build update query
    updates = []
    params = []
    
    if 'status' in data:
        if data['status'] not in ['pending', 'in_progress', 'reviewing', 'fixing', 'completed', 'approved']:
            return jsonify({'error': 'Invalid status'}), 400
        updates.append('status = ?')
        params.append(data['status'])
    if 'description' in data:
        updates.append('description = ?')
        params.append(data['description'])
    if 'code_snapshot' in data:
        updates.append('code_snapshot = ?')
        params.append(data['code_snapshot'])
    if 'iterations' in data:
        updates.append('iterations = ?')
        params.append(data['iterations'])
    if 'sub_agent' in data:
        updates.append('sub_agent = ?')
        params.append(data['sub_agent'])
    
    updates.append('updated_at = CURRENT_TIMESTAMP')
    params.append(task_id)
    
    cursor.execute(
        f"UPDATE tasks SET {', '.join(updates)} WHERE id = ?",
        params
    )
    db.commit()
    
    return jsonify({'message': 'Task updated'})

@app.route('/api/tasks/<int:task_id>', methods=['DELETE'])
def delete_task(task_id):
    """Delete a task and its reviews"""
    db = get_db()
    cursor = db.cursor()
    
    cursor.execute('DELETE FROM reviews WHERE task_id = ?', (task_id,))
    cursor.execute('DELETE FROM tasks WHERE id = ?', (task_id,))
    db.commit()
    
    return jsonify({'message': 'Task deleted'})

@app.route('/api/tasks/<int:task_id>/review', methods=['POST'])
def submit_review(task_id):
    """Submit a code review for a task"""
    data = request.get_json()
    
    if not data.get('reviewer') or not data.get('status'):
        return jsonify({'error': 'reviewer and status are required'}), 400
    
    if data['status'] not in ['approved', 'changes_requested']:
        return jsonify({'error': 'status must be approved or changes_requested'}), 400
    
    db = get_db()
    cursor = db.cursor()
    
    # Check if task exists
    cursor.execute('SELECT * FROM tasks WHERE id = ?', (task_id,))
    task = cursor.fetchone()
    
    if not task:
        return jsonify({'error': 'Task not found'}), 404
    
    # Create review record
    comments_json = json.dumps(data.get('comments', []))
    
    cursor.execute(
        'INSERT INTO reviews (task_id, reviewer, status, comments, code_snapshot) VALUES (?, ?, ?, ?, ?)',
        (task_id, data['reviewer'], data['status'], comments_json, data.get('code_snapshot', ''))
    )
    
    # Update task status and iterations
    new_status = 'reviewing' if data['status'] == 'changes_requested' else 'approved'
    new_iterations = task['iterations'] + 1
    
    cursor.execute(
        'UPDATE tasks SET status = ?, iterations = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
        (new_status, new_iterations, task_id)
    )
    
    db.commit()
    
    return jsonify({
        'message': 'Review submitted',
        'status': data['status'],
        'iterations': new_iterations
    }), 201

@app.route('/api/tasks/<int:task_id>/respond', methods=['POST'])
def sub_agent_respond(task_id):
    """Sub-agent responds to review with code changes"""
    data = request.get_json()
    
    db = get_db()
    cursor = db.cursor()
    
    # Check if task exists
    cursor.execute('SELECT * FROM tasks WHERE id = ?', (task_id,))
    task = cursor.fetchone()
    
    if not task:
        return jsonify({'error': 'Task not found'}), 404
    
    # Update task with new code and set to fixing/in_progress
    new_status = 'in_progress' if task['status'] == 'reviewing' else task['status']
    
    cursor.execute(
        'UPDATE tasks SET code_snapshot = ?, status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
        (data.get('code_snapshot', ''), new_status, task_id)
    )
    
    db.commit()
    
    return jsonify({
        'message': 'Response recorded',
        'status': new_status
    })

@app.route('/api/tasks/<int:task_id>/approve', methods=['POST'])
def approve_task(task_id):
    """Approve a task (final approval)"""
    db = get_db()
    cursor = db.cursor()
    
    cursor.execute('SELECT * FROM tasks WHERE id = ?', (task_id,))
    task = cursor.fetchone()
    
    if not task:
        return jsonify({'error': 'Task not found'}), 404
    
    cursor.execute(
        'UPDATE tasks SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
        ('approved', task_id)
    )
    
    # Create final approval review
    cursor.execute(
        'INSERT INTO reviews (task_id, reviewer, status, comments) VALUES (?, ?, ?, ?)',
        (task_id, task['parent_agent'], 'approved', '[]')
    )
    
    db.commit()
    
    return jsonify({'message': 'Task approved', 'status': 'approved'})

# ============== MAIN ==============

if __name__ == '__main__':
    # Initialize database on startup
    if not os.path.exists(DATABASE):
        init_db()
    else:
        init_db()  # Run anyway to ensure tables exist
    
    print("🚀 OSINT Entity Tracker API running on http://localhost:5000")
    print("📋 Endpoints:")
    print("   GET    /api/entities          - List entities (supports ?tag=&search=)")
    print("   GET    /api/entities/:id      - Get entity details")
    print("   POST   /api/entities          - Create entity")
    print("   PUT    /api/entities/:id      - Update entity")
    print("   DELETE /api/entities/:id      - Delete entity")
    print("   GET    /api/entities/:id/findings")
    print("   POST   /api/entities/:id/findings")
    print("   PUT    /api/findings/:id")
    print("   DELETE /api/findings/:id")
    print("   GET    /api/tags")
    print("   GET    /api/stats")
    print("   POST   /api/auth/login")
    print("   --- Task Management ---")
    print("   GET    /api/tasks             - List tasks (supports ?status=)")
    print("   GET    /api/tasks/:id         - Get task with reviews")
    print("   POST   /api/tasks             - Create task (spawn sub-agent)")
    print("   PUT    /api/tasks/:id         - Update task")
    print("   DELETE /api/tasks/:id         - Delete task")
    print("   POST   /api/tasks/:id/review  - Submit code review")
    print("   POST   /api/tasks/:id/respond  - Sub-agent responds to review")
    print("   POST   /api/tasks/:id/approve  - Final approval")
    
    app.run(host='0.0.0.0', port=5000, debug=True)
