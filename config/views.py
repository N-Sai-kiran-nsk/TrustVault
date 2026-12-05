from django.http import JsonResponse
from django.shortcuts import render


def health(request):
    return JsonResponse({'status': 'ok'})


def csrf_failure(request, reason=''):
    return render(
        request,
        '403.html',
        {'csrf_failed': True},
        status=403,
    )
