from django.views.generic import UpdateView


class GymConfigEdit(UpdateView):
    permission_required = "config.change_gymconfig"
