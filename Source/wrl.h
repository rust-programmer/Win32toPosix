#pragma once
#include "windows.h"

namespace Microsoft {
namespace WRL {

template <typename T>
class ComPtr {
private:
    T* ptr_;

public:
    ComPtr() : ptr_(nullptr) {}
    ComPtr(T* p) : ptr_(p) { if (ptr_) ptr_->AddRef(); }
    ComPtr(const ComPtr& other) : ptr_(other.ptr_) { if (ptr_) ptr_->AddRef(); }
    
    ~ComPtr() { if (ptr_) ptr_->Release(); }

    T* Get() const { return ptr_; }
    T** GetAddressOf() { return &ptr_; }
    T** operator&() { return &ptr_; }
    T* operator->() const { return ptr_; }

    ComPtr& operator=(const ComPtr& other) {
        if (ptr_ != other.ptr_) {
            if (ptr_) ptr_->Release();
            ptr_ = other.ptr_;
            if (ptr_) ptr_->AddRef();
        }
        return *this;
    }

    void Reset() {
        if (ptr_) {
            ptr_->Release();
            ptr_ = nullptr;
        }
    }

    template <typename U>
    HRESULT As(ComPtr<U>* p) const {
        if (!ptr_) return E_POINTER;
        return ptr_->QueryInterface(__uuidof(U), reinterpret_cast<void**>(p->GetAddressOf()));
    }
};

} // namespace WRL
} // namespace Microsoft
