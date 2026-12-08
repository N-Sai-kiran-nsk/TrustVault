from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from django.views.decorators.cache import cache_control
from django.views.decorators.http import require_safe


def health(request):
    return JsonResponse({'status': 'ok'})


def csrf_failure(request, reason=''):
    return render(
        request,
        '403.html',
        {'csrf_failed': True},
        status=403,
    )


@require_safe
@cache_control(public=True, max_age=86400)
def robots_txt(request):
    return HttpResponse(
        'User-agent: *\nDisallow: /\n',
        content_type='text/plain; charset=utf-8',
    )


@require_safe
@cache_control(public=True, max_age=86400)
def favicon(request):
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
        '<rect width="64" height="64" rx="14" fill="#1f5eff"/>'
        '<path d="M32 12 18 18v12c0 10.4 5.9 18.1 14 21.6 8.1-3.5 14-11.2 '
        '14-21.6V18L32 12Z" fill="none" stroke="#fff" stroke-width="3.4" '
        'stroke-linejoin="round"/>'
        '<path d="m25 31 5 5 10-11" fill="none" stroke="#fff" stroke-width="3.4" '
        'stroke-linecap="round" stroke-linejoin="round"/></svg>'
    )
    return HttpResponse(svg, content_type='image/svg+xml')
