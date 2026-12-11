from django.urls import include, path
from app.config import views

patterns_gym = [
    path("edit", views.GymConfigEdit.as_view(), name="edit"),
]

urlpatterns = [
    path("gym-config/", include((patterns_gym, "gym_config"), namespace="gym_config")),
]
