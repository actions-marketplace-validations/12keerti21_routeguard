from django.urls import path

from idp import views

urlpatterns = [
    path("scim/<slug:source_slug>/v2/Users/<str:user_id>", views.ScimUserView.as_view()),
    path("open/<slug:source_slug>/v2/Users/<str:user_id>", views.OpenUserView.as_view()),
    path("sso/<slug:source_slug>/acs", views.AcsView.as_view()),
    path("settings/apps/<int:pk>/disable", views.AppDisableView.as_view()),
]
