INSERT INTO permissions (id)
VALUES ('passec.read'), ('passec.edit')
ON CONFLICT (id) DO NOTHING;

INSERT INTO roles (id)
VALUES ('passec')
ON CONFLICT (id) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
VALUES ('passec', 'passec.read'), ('passec', 'passec.edit')
ON CONFLICT (role_id, permission_id) DO NOTHING;
