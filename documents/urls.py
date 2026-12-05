from django.urls import path

from . import views

urlpatterns = [
    path('', views.my_documents, name='my_documents'),
    path('shared/', views.shared_documents, name='shared_documents'),
    path('upload/', views.upload_document, name='upload_document'),
    path('<uuid:document_id>/', views.document_detail, name='document_detail'),
    path('<uuid:document_id>/view/', views.view_document, name='view_document'),
    path(
        '<uuid:document_id>/preview/<int:page_number>/',
        views.preview_page,
        name='preview_page',
    ),
    path(
        '<uuid:document_id>/download/',
        views.download_document,
        name='download_document',
    ),
    path('<uuid:document_id>/share/', views.share_document, name='share_document'),
    path(
        '<uuid:document_id>/revoke/',
        views.revoke_document,
        name='revoke_document',
    ),
    path(
        '<uuid:document_id>/delete/',
        views.delete_document,
        name='delete_document',
    ),
]
