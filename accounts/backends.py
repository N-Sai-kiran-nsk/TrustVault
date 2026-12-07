"""Authentication backends for TrustVault."""

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend
from django.db.models import Q


class EmailOrUsernameBackend(ModelBackend):
    """Allow login with either username or email (case-insensitive)."""

    def authenticate(self, request, username=None, password=None, **kwargs):
        UserModel = get_user_model()
        identifier = (username or kwargs.get(UserModel.USERNAME_FIELD) or '').strip()
        if not identifier or password is None:
            return None

        candidates = UserModel._default_manager.filter(
            Q(**{f'{UserModel.USERNAME_FIELD}__iexact': identifier})
            | Q(email__iexact=identifier)
        )
        # Deterministic order; reject ambiguous email matches.
        users = list(candidates.order_by('pk')[:2])
        if not users:
            # Run the default password hasher to reduce timing leaks.
            UserModel().set_password(password)
            return None
        if len(users) > 1:
            return None

        user = users[0]
        if user.check_password(password) and self.user_can_authenticate(user):
            return user
        return None
