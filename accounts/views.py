from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import login, logout, authenticate
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from .forms import RegisterForm, LoginForm, ProfileUpdateForm, AdminUserEditForm
from .models import CustomUser, LoginHistory
from .decorators import role_required
from django.db.models import Q


def register_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard:home')
    form = RegisterForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        form.save()
        messages.success(request, 'Account created successfully! Please log in.')
        return redirect('accounts:login')
    return render(request, 'accounts/register.html', {'form': form})

def login_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard:home')
    form = LoginForm(data=request.POST or None)
    if request.method == 'POST' and form.is_valid():
        user = form.get_user()
        login(request, user)
        ip = request.META.get('REMOTE_ADDR')
        LoginHistory.objects.create(user=user, ip_address=ip, status='success')
        messages.success(request, f'Welcome back, {user.username}!')
        return redirect('dashboard:home')
    return render(request, 'accounts/login.html', {'form': form})

def logout_view(request):
    logout(request)
    messages.info(request, 'You have been logged out.')
    return redirect('accounts:login')

@login_required
def profile_view(request):
    form = ProfileUpdateForm(request.POST or None, instance=request.user)
    if request.method == 'POST' and form.is_valid():
        form.save()
        messages.success(request, 'Profile updated successfully.')
        return redirect('accounts:profile')
    login_history = LoginHistory.objects.filter(user=request.user).order_by('-login_time')[:10]
    return render(request, 'accounts/profile.html', {'form': form, 'login_history': login_history})

@login_required
@role_required('Admin')
def user_list(request):
    query = request.GET.get('q', '')
    role  = request.GET.get('role', '')
    users = CustomUser.objects.all().order_by('-date_joined')
    if query:
        users = users.filter(
            Q(username__icontains=query) | Q(email__icontains=query)
        )
    if role:
        users = users.filter(role=role)
    return render(request, 'accounts/user_list.html', {
        'users': users, 'query': query, 'role': role
    })


@login_required
@role_required('Admin')
def user_edit(request, pk):
    user = get_object_or_404(CustomUser, pk=pk)
    form = AdminUserEditForm(request.POST or None, instance=user)
    if request.method == 'POST' and form.is_valid():
        form.save()
        messages.success(request, f'User {user.username} updated.')
        return redirect('accounts:user_list')
    return render(request, 'accounts/user_edit.html', {'form': form, 'target_user': user})

@login_required
@role_required('Admin')
def user_delete(request, pk):
    user = get_object_or_404(CustomUser, pk=pk)
    if request.method == 'POST':
        username = user.username
        user.delete()
        messages.success(request, f'User {username} deleted.')
        return redirect('accounts:user_list')
    return render(request, 'accounts/user_confirm_delete.html', {'target_user': user})

@login_required
@role_required('Admin')
def login_history_view(request):
    history = LoginHistory.objects.select_related('user').order_by('-login_time')[:100]
    return render(request, 'accounts/login_history.html', {'history': history})
