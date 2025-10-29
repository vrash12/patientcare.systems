<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Redirect;
use Illuminate\Support\Str;
use Illuminate\Support\Facades\Log;
use App\Models\User;
use App\Helpers\UserAuditHelper;

class ProfileController extends Controller
{
    /**
     * Require authentication on all methods.
     */
    public function __construct()
    {
        $this->middleware('auth');
    }

    /**
     * Show the "My Account" form.
     */
    public function edit()
    {
        $user    = Auth::user();
        $patient = $user->patient;  // assumes User->patient() relationship

        return view('patient.account', compact('user', 'patient'));
    }

    /**
     * Persist changes to profile (name, email, contact, etc.).
     */
    public function update(Request $request)
    {
        $user    = Auth::user();
        $patient = $user->patient;

        $data = $request->validate([
            'patient_last_name'  => 'required|string|max:100',
            'patient_first_name' => 'required|string|max:100',
            'middle_initial'     => 'nullable|string|size:1',
            'sex'                => 'nullable|in:male,female,other',
            'patient_birthday'   => 'nullable|date',
            'civil_status'       => 'nullable|in:single,married,widowed,divorced',
            'email'              => 'required|email|unique:patients,email,'.$patient->patient_id.',patient_id',
            'phone_number'       => 'nullable|string|max:20',
             'profile_photo'      => 'nullable|image|max:2048',
        ]);
          if ($request->hasFile('profile_photo')) {
            // delete old file if exists
            if ($patient->profile_photo) {
                Storage::disk('public')->delete('patient/images/'.$patient->profile_photo);
            }
            $file      = $request->file('profile_photo');
            $filename  = Str::uuid().'.'.$file->getClientOriginalExtension();
            $file->storeAs('patient/images', $filename, 'public');
            $data['profile_photo'] = $filename;
        }


        // Filter out unchanged fields
        $updateData = array_filter($data, function ($value, $key) use ($patient) {
            return $patient->$key !== $value;
        }, ARRAY_FILTER_USE_BOTH);

        if (!empty($updateData)) {
            // 1) Update patient table
            $patient->update($updateData);
        }

        // Update User record if email has changed
        if ($user->email !== $data['email']) {
            $user->update([
                'email'    => $data['email'],
                'username' => explode('@', $data['email'])[0],
            ]);
        }



        return Redirect::route('patient.account')
                       ->with('status', 'profile-updated');
    }

    /**
     * Persist a password change.
     */
    public function updatePassword(Request $request)
    {
        $request->validate([
            'current_password' => ['required', 'current-password'],
            'password'         => ['required', 'string', 'min:8', 'confirmed'],
        ]);

        $user = $request->user();

        try {
            // Update the password
            $user->update([
                'password' => Hash::make($request->password),
            ]);

            // Log success
            Log::info('Password updated successfully for user ID: ' . $user->id);

            return Redirect::route('patient.account')
                           ->with('status', 'password-updated');
        } catch (\Exception $e) {
            // Log the error
            Log::error('Failed to update password for user ID: ' . $user->id . '. Error: ' . $e->getMessage());

            return Redirect::route('patient.account')
                           ->withErrors(['password' => 'Failed to update password. Please try again later.']);
        }
    }

    /**
     * Reset a patient's password.
     */
    public function resetPatientPassword(Request $request, $patientId)
    {
        $request->validate([
            'password' => ['required', 'string', 'min:8', 'confirmed'],
        ]);

        // Find the patient by ID
        $patient = User::where('patient_id', $patientId)->firstOrFail();

        try {
            // Retrieve the related patient details (assuming a relationship exists)
            $patientDetails = $patient->patient; // Ensure the User model has a `patient()` relationship

            // Update the patient's password
            $patient->update([
                'password' => Hash::make($request->password),
            ]);

            // Log the action
            Log::info('Password reset successfully for patient ID: ' . $patientId . ' by user ID: ' . Auth::id());

            // Audit log
            UserAuditHelper::log(
                'reset-password',
                'admission',
                "Password reset for patient ID: {$patientId} ({$patient->username})",
                [
                    'affected_table' => 'users',
                    'affected_record_id' => $patient->id,
                    'patient_id' => $patientId,
                    'patient_name' => $patientDetails
                        ? "{$patientDetails->patient_first_name} {$patientDetails->patient_last_name}"
                        : 'Unknown',
                ]
            );

            return back()->with('success', 'Password reset successfully.');
        } catch (\Exception $e) {
            // Log the error
            Log::error('Failed to reset password for patient ID: ' . $patientId . '. Error: ' . $e->getMessage());

            return back()->withErrors(['error' => 'Failed to reset password. Please try again later.']);
        }
    }
}
