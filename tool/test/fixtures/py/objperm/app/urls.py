from rest_framework.routers import DefaultRouter

from app.views import PlanViewSet

router = DefaultRouter()
router.register(r"plan", PlanViewSet, basename="plan")
urlpatterns = router.urls
