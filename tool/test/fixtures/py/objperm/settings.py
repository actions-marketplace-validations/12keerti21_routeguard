ROOT_URLCONF = "app.urls"
REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["app.permissions.OwnerPermission"]}
