class FormMixin:
    template_name = "form.html"


# reads the attributes it is given
class ProjectPermissionMixin:
    permission_required = False

    def dispatch(self, request, *args, **kwargs):
        if self.permission_required and not request.user.has_perm(self.permission_required):
            raise PermissionDenied()
        return super().dispatch(request, *args, **kwargs)
