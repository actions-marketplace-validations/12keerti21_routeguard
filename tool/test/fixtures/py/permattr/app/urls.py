from django.urls import path
from app import views

urlpatterns = [
    path("config/edit", views.ConfigEdit.as_view()),
    path("config/checked", views.ConfigEditChecked.as_view()),
    path("config/django", views.ConfigEditDjango.as_view()),
]
